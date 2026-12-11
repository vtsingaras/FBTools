#include "Features.h"

#include <algorithm>
#include <map>
#include <unordered_map>
#include <unordered_set>

#include <ida.hpp>
#include <idp.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <lines.hpp>
#include <name.hpp>
#include <segment.hpp>
#include <typeinf.hpp>
#include <ua.hpp>
#include <xref.hpp>

#include "../Core/Analysis.h"
#include "../Core/Util.h"
#include "../Frostbite/Hash.h"

namespace fbt
{
	namespace
	{
		constexpr size_t kMaxVtableSlots = 32;
		constexpr int kMaxFunctionInsns = 2048;

		struct MessageType
		{
			const FbType* m_Type;
			bool m_Abstract;
		};

		// Messages are reflected as field-less value types named *Message*.
		std::vector<MessageType> CollectMessages( const TypeDb& db )
		{
			std::vector<MessageType> Out;
			for ( const auto& Type : db.Types( ) )
			{
				if ( Type.m_Kind != TypeKind::ValueType || Type.m_FieldCount != 0 )
					continue;
				if ( Type.m_Name.find( "Message" ) == std::string::npos )
					continue;
				// Abstract message bases have no default instance.
				bool Abstract = Type.m_Name.find( "MessageBase" ) != std::string::npos || Type.m_DefaultInstance == BADADDR;
				Out.push_back( { &Type, Abstract } );
			}
			return Out;
		}

		// Resolves a vtable slot to code (follows PPC function descriptors).
		ea_t SlotFunction( const Reader& r, ea_t slotValue )
		{
			if ( r.IsCodePointer( slotValue ) )
				return slotValue;
			ea_t Entry = 0;
			if ( r.IsDataPointer( slotValue ) && r.ReadPtr( slotValue, Entry ) && r.IsCodePointer( Entry ) )
				return Entry;
			return BADADDR;
		}

		std::vector<ea_t> ReadVtable( const Reader& r, ea_t vtable )
		{
			std::vector<ea_t> Slots;
			for ( size_t i = 0; i < kMaxVtableSlots; i++ )
			{
				ea_t Value = 0;
				if ( !r.ReadPtr( vtable + static_cast< ea_t >( i * static_cast< size_t >( r.PtrSize( ) ) ), Value ) )
					break;
				ea_t Fn = SlotFunction( r, Value );
				if ( Fn == BADADDR )
					break;
				Slots.push_back( Fn );
			}
			return Slots;
		}

		struct SlotName
		{
			size_t m_Slot;
			const char* m_Method;
			const char* m_Mangled32; // "?%s@" + type + "@fb@@" + suffix
		};

		const SlotName kCommonSlots[] =
		{
			{ 0, "GetType", "EBEPBVTypeInfo@2@XZ" },
			{ 1, "`scalar deleting destructor'", nullptr },
		};

		const SlotName kFb2NetSlots[] =
		{
			{ 3, "GetNmInitiator", "EBE?AW4Initiator@NetworkableMessage@2@XZ" },
			{ 6, "GeneratedWriteTo", "MBEXPAVIBitStreamWrite@2@AAVNetworkableMessageContext@2@@Z" },
			{ 7, "GeneratedReadFrom", "MAE_NPAVIBitStreamRead@2@AAVNetworkableMessageContext@2@@Z" },
			{ 8, "GeneratedClone", "EBEPAVNetworkableMessage@2@XZ" },
		};

		const SlotName kFb2013NetSlots[] =
		{
			{ 3, "GetNmInitiator", "EBE?AW4Initiator@NetworkableMessage@2@XZ" },
			{ 7, "GeneratedWriteTo", "MBEXPAVIBitStreamWrite@2@AAVNetworkableMessageContext@2@@Z" },
			{ 8, "GeneratedReadFrom", "MAE_NPAVIBitStreamRead@2@AAVNetworkableMessageContext@2@@Z" },
			{ 9, "GeneratedClone", "EBEPAVNetworkableMessage@2@XZ" },
		};

		std::string MethodName( const SlotName& slot, const std::string& type, const std::string& ns, int ptrSize, bool msvc )
		{
			std::string Method = slot.m_Slot == 1 ? "destructor" : slot.m_Method;
			if ( msvc )
			{
				if ( slot.m_Slot == 1 && ptrSize == 4 && IsPlainIdentifier( type ) )
					return "??_G" + type + "@" + ns + "@@UAEPAXI@Z";
				if ( slot.m_Mangled32 && ptrSize == 4 && IsPlainIdentifier( type ) )
					return std::string( "?" ) + slot.m_Method + "@" + type + "@" + ns + "@@" + slot.m_Mangled32;
			}
			else
			{
				// Itanium: deleting destructor "D0Ev"; other methods as nested
				// names without a parameter list (signature unknown).
				std::string Scope = ItaniumName( { ns, type } );
				if ( !Scope.empty( ) )
				{
					if ( slot.m_Slot == 1 )
						return Scope.substr( 0, Scope.size( ) - 1 ) + "D0Ev";
					return ItaniumName( { ns, type, Method } );
				}
			}
			// 64-bit MSVC / template names: readable form.
			return ns + "::" + SanitizeIdentifier( type ) + "::" + Method;
		}

		bool HasDummyName( ea_t ea )
		{
			return !has_user_name( get_flags( ea ) );
		}

		bool FunctionRefersTo( ea_t start, ea_t end, ea_t target, uint64_t immediate, bool* hasImmediate )
		{
			ea_t Ea = start;
			for ( int i = 0; i < kMaxFunctionInsns && Ea != BADADDR && Ea < end; i++ )
			{
				insn_t Insn;
				if ( decode_insn( &Insn, Ea ) > 0 )
				{
					for ( int Op = 0; Op < UA_MAXOP && Insn.ops[Op].type != o_void; Op++ )
					{
						const op_t& O = Insn.ops[Op];
						if ( ( O.type == o_mem || O.type == o_displ || O.type == o_imm ) && ( O.addr == target || O.value == target ) && target != 0 )
							return true;
						if ( hasImmediate && O.type == o_imm && O.value == immediate )
							*hasImmediate = true;
					}

					xrefblk_t X;
					for ( bool Ok = X.first_from( Ea, XREF_DATA ); Ok; Ok = X.next_from( ) )
					{
						if ( X.to == target )
							return true;
					}
				}
				Ea = next_head( Ea, end );
			}
			return false;
		}
	}

	MessageStats RenameMessages( const TypeDb& db )
	{
		MessageStats Stats;
		const Reader& R = db.GetReader( );
		const auto& L = db.GetLayout( );
		const std::string Ns = L.m_Namespace;
		const bool Msvc = inf_get_cc_id( ) == COMP_MS;

		if ( L.m_ValueDefault < 0 )
		{
			Stats.m_Note = std::string( L.m_Name ) + " value types have no default instance; message vtables cannot be located";
			msg( "[FBTools] RenameMessages: %s\n", Stats.m_Note.c_str( ) );
			return Stats;
		}

		auto Messages = CollectMessages( db );
		Stats.m_Messages = Messages.size( );

		struct Found
		{
			const FbType* m_Type;
			ea_t m_Vtable;
			std::vector<ea_t> m_Slots;
		};
		std::vector<Found> Vtables;
		std::unordered_map<ea_t, size_t> SlotUse;
		std::unordered_set<ea_t> SeenVtables;

		for ( const auto& Message : Messages )
		{
			if ( Message.m_Abstract )
				continue;

			ea_t Vtable = 0;
			if ( !R.ReadPtr( Message.m_Type->m_DefaultInstance, Vtable ) || !R.IsDataPointer( Vtable ) )
				continue;

			auto Slots = ReadVtable( R, Vtable );
			if ( Slots.empty( ) )
				continue;

			// Two messages sharing a vtable means the default instance is a
			// base message object; don't name it after either.
			if ( !SeenVtables.insert( Vtable ).second )
				continue;

			for ( ea_t Fn : std::unordered_set<ea_t>( Slots.begin( ), Slots.end( ) ) )
				SlotUse[Fn]++;

			Vtables.push_back( { Message.m_Type, Vtable, Slots } );
		}

		const SlotName* NetSlots = nullptr;
		size_t NetCount = 0;
		if ( L.m_Version == FbVersion::Fb2 )
		{
			NetSlots = kFb2NetSlots;
			NetCount = std::size( kFb2NetSlots );
		}
		else if ( L.m_Version == FbVersion::Fb2013 || L.m_Version == FbVersion::Fb2014 )
		{
			NetSlots = kFb2013NetSlots;
			NetCount = std::size( kFb2013NetSlots );
		}

		for ( const auto& V : Vtables )
		{
			const std::string& Name = V.m_Type->m_Name;
			if ( HasDummyName( V.m_Vtable ) )
			{
				std::string VtName = Msvc ? ( IsPlainIdentifier( Name ) ? "??_7" + Name + "@" + Ns + "@@6B@" : "" ) : ItaniumName( { Ns, Name }, "_ZTVN" );
				SetNameUnique( V.m_Vtable, VtName.empty( ) ? "vtbl_" + SanitizeIdentifier( Name ) : VtName );
			}
			Stats.m_Vtables++;

			auto NameSlot = [&]( const SlotName& Slot )
			{
				if ( Slot.m_Slot >= V.m_Slots.size( ) )
					return;
				ea_t Fn = V.m_Slots[Slot.m_Slot];
				// Shared implementations (inherited from a base message) keep
				// their name; renaming them after one message is wrong.
				if ( SlotUse[Fn] > 1 )
				{
					Stats.m_SharedSlots++;
					return;
				}
				if ( HasDummyName( Fn ) )
					SetNameUnique( Fn, MethodName( Slot, Name, Ns, L.m_PtrSize, Msvc ) );
			};

			for ( const auto& Slot : kCommonSlots )
				NameSlot( Slot );

			// Networkable messages have the extra generated methods.
			if ( NetSlots && V.m_Slots.size( ) > NetSlots[NetCount - 1].m_Slot )
			{
				for ( size_t i = 0; i < NetCount; i++ )
					NameSlot( NetSlots[i] );
			}

			// Constructors / initialisers: functions storing the vtable.
			std::unordered_set<ea_t> Done;
			for ( ea_t Ref : CodeDataRefsTo( V.m_Vtable, 256 ) )
			{
				ea_t Start = get_func_start( Ref );
				fchunk_info_t Chunk;
				if ( Start == BADADDR || !get_fchunk_info( &Chunk, Start ) || !Done.insert( Start ).second )
					continue;
				if ( !HasDummyName( Start ) )
					continue;

				bool HasSize = false;
				if ( FunctionRefersTo( Chunk.start_ea, Chunk.end_ea, V.m_Type->m_DefaultInstance, V.m_Type->m_Size, &HasSize ) )
					SetNameUnique( Start, "dynamic_initializer_for_default_" + SanitizeIdentifier( Name ) );
				else if ( HasSize && V.m_Type->m_Size > 8 )
					SetNameUnique( Start, Ns + "::create" + SanitizeIdentifier( Name ) );
				else if ( Msvc && L.m_PtrSize == 4 && IsPlainIdentifier( Name ) )
					SetNameUnique( Start, "??0" + Name + "@" + Ns + "@@QAE@XZ" );
				else if ( !Msvc && !ItaniumName( { Ns, Name } ).empty( ) )
				{
					std::string Base = ItaniumName( { Ns, Name } );
					SetNameUnique( Start, Base.substr( 0, Base.size( ) - 1 ) + "C1Ev" );
				}
				else
					SetNameUnique( Start, Ns + "::" + SanitizeIdentifier( Name ) + "::" + SanitizeIdentifier( Name ) );
				Stats.m_Constructors++;
			}
		}

		msg( "[FBTools] RenameMessages: %zu message types, %zu vtables named, %zu shared slots left alone, %zu constructors/initialisers\n",
			 Stats.m_Messages, Stats.m_Vtables, Stats.m_SharedSlots, Stats.m_Constructors );
		return Stats;
	}

	MessageStats FindMessageHandlers( const TypeDb& db )
	{
		MessageStats Stats;
		const auto& T = db.Target( );
		const Reader& R = db.GetReader( );

		if ( !T.IsX86( ) )
		{
			// PowerPC can't encode a 32-bit hash as one immediate (lis/ori pairs).
			Stats.m_Note = "message handler search needs x86/x64 code (32-bit compare immediates)";
			msg( "[FBTools] FindMessageHandlers: %s\n", Stats.m_Note.c_str( ) );
			return Stats;
		}

		auto Messages = CollectMessages( db );
		Stats.m_Messages = Messages.size( );

		std::map<ea_t, std::vector<std::string>> Handlers;

		for ( const auto& Message : Messages )
		{
			const std::string& Name = Message.m_Type->m_Name;
			std::vector<uint32_t> Hashes = { fb::Hash( Name.c_str( ) ) };
			if ( Message.m_Abstract && Name.size( ) > 4 && Name.compare( Name.size( ) - 4, 4, "Base" ) == 0 )
				Hashes.push_back( fb::Hash( Name.substr( 0, Name.size( ) - 4 ).c_str( ) ) );

			for ( uint32_t Hash : Hashes )
			{
				uchar Bytes[4];
				for ( int i = 0; i < 4; i++ )
					Bytes[i] = static_cast< uchar >( T.m_BigEndian ? ( Hash >> ( 24 - 8 * i ) ) : ( Hash >> ( 8 * i ) ) );

				for ( const auto& Seg : R.Segments( ) )
				{
					if ( !Seg.m_IsCode )
						continue;

					ea_t Ea = Seg.m_Start;
					for ( int Hits = 0; Hits < 4096 && Ea < Seg.m_End; Hits++ )
					{
						ea_t Found = bin_search( Ea, Seg.m_End, Bytes, nullptr, 4, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW | BIN_SEARCH_NOBREAK );
						if ( Found == BADADDR )
							break;
						Ea = Found + 1;

						ea_t Head = get_item_head( Found );
						if ( !is_code( get_flags( Head ) ) )
							continue;

						insn_t Insn;
						if ( decode_insn( &Insn, Head ) <= 0 )
							continue;

						qstring Mnem;
						print_insn_mnem( &Mnem, Head );
						if ( Mnem != "cmp" )
							continue;

						bool Match = false;
						for ( int Op = 0; Op < UA_MAXOP && Insn.ops[Op].type != o_void; Op++ )
						{
							if ( Insn.ops[Op].type == o_imm && static_cast< uint32_t >( Insn.ops[Op].value ) == Hash )
								Match = true;
						}
						if ( !Match )
							continue;

						set_cmt( Head, Name.c_str( ), true );
						ea_t Fn = get_func_start( Head );
						if ( Fn == BADADDR )
							continue;

						auto& List = Handlers[Fn];
						if ( std::find( List.begin( ), List.end( ), Name ) == List.end( ) )
							List.push_back( Name );
					}
				}
			}
		}

		for ( auto& [Fn, Names] : Handlers )
		{
			Stats.m_Handlers++;
			if ( !HasDummyName( Fn ) )
				continue;

			std::string Name = "OnMessage_" + SanitizeIdentifier( Names[0] );
			if ( Names.size( ) == 2 )
				Name += "_" + SanitizeIdentifier( Names[1] );
			else if ( Names.size( ) > 2 )
				Name += "_and_" + std::to_string( Names.size( ) - 1 ) + "_more";

			SetNameUnique( Fn, Name );

			std::string Cmt = "Handles:";
			for ( const auto& N : Names )
				Cmt += " " + N;
			set_func_cmt_ea( Fn, Cmt.c_str( ), true );
		}

		msg( "[FBTools] FindMessageHandlers: %zu message types, %zu handler functions\n", Stats.m_Messages, Stats.m_Handlers );
		return Stats;
	}
}
