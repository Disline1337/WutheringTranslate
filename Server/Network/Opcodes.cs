// Opcodes.cs — mirrors Protocol.hpp
namespace Server.Network;

public static class Opcodes
{
    // Launcher → Server
    public const ushort L_HELLO          = 0x0100;
    public const ushort L_PAK_STATUS     = 0x0101;
    public const ushort L_PAK_VERIFY     = 0x0102;
    public const ushort L_GAME_ATTACHED  = 0x0103;
    public const ushort L_MODULE_REQUEST = 0x0104;
    public const ushort L_MODULE_RESULT  = 0x0105;
    public const ushort L_LOG            = 0x0106;

    // Server → Launcher
    public const ushort S_HELLO_OK       = 0x0200;
    public const ushort S_PAK_DOWNLOAD   = 0x0201;
    public const ushort S_PAK_OK         = 0x0202;
    public const ushort S_PAK_MISMATCH   = 0x0203;
    public const ushort S_MODULE_DATA    = 0x0204;
    public const ushort S_ERROR          = 0x0205;
    public const ushort S_MODULE_CONNECTED = 0x0206;
    public const ushort S_PAK_UPDATE_START = 0x0207; // [name: string, sha256: string, totalSize: u64]
    public const ushort S_PAK_UPDATE_CHUNK = 0x0208; // [data: bytes]
    public const ushort S_PAK_UPDATE_END   = 0x0209; // (empty) — file transfer complete

    // Module → Server
    public const ushort M_HELLO          = 0x0300;
    public const ushort M_HOOK_STATUS    = 0x0301;
    public const ushort M_ACE_LOG        = 0x0302;
    public const ushort M_HEARTBEAT      = 0x0303;

    // Server → Module
    public const ushort S_MODULE_OK      = 0x0400;
    public const ushort S_MODULE_KILL    = 0x0401;
    public const ushort S_HEARTBEAT_ACK  = 0x0402;
}

public enum ClientType { Launcher, Module }