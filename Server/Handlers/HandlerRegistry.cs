using Server.Network;
using Server.Services;
using Server.Config;
using System.Collections.Concurrent;

namespace Server.Handlers
{
    public delegate Task PacketHandler(ClientSession client, byte[] payload);
    
    public class HandlerRegistry
    {
        private readonly ConcurrentDictionary<ushort, PacketHandler> _handlers = new();
        private readonly PakScanner _pakScanner;
        private readonly ModuleService _moduleService;
        private readonly ServerConfig _config;
        private volatile ClientSession? _launcherSession;
        
        public HandlerRegistry(PakScanner pakScanner, ModuleService moduleService, ServerConfig config)
        {
            _pakScanner = pakScanner;
            _moduleService = moduleService;
            _config = config;
            
            RegisterLauncherHandlers();
            RegisterModuleHandlers();
        }
        
        private void RegisterLauncherHandlers()
        {
            _handlers[Opcodes.L_HELLO] = HandleHello;
            _handlers[Opcodes.L_PAK_STATUS] = HandlePakStatus;
            _handlers[Opcodes.L_PAK_VERIFY] = HandlePakVerify;
            _handlers[Opcodes.L_GAME_ATTACHED] = HandleGameAttached;
            _handlers[Opcodes.L_MODULE_REQUEST] = HandleModuleRequest;
            _handlers[Opcodes.L_MODULE_RESULT] = HandleModuleResult;
            _handlers[Opcodes.L_LOG] = HandleLog;
        }
        
        private void RegisterModuleHandlers()
        {
            _handlers[Opcodes.M_HELLO] = HandleModuleHello;
            _handlers[Opcodes.M_HOOK_STATUS] = HandleHookStatus;
            _handlers[Opcodes.M_ACE_LOG] = HandleAceLog;
            _handlers[Opcodes.M_HEARTBEAT] = HandleHeartbeat;
        }
        
        private static string Sid(ClientSession c) => c.Id.ToString()[..8];

        public async Task HandlePacketAsync(ClientSession client, ushort opcode, byte[] payload)
        {
            if (_handlers.TryGetValue(opcode, out var handler))
            {
                try
                {
                    await handler(client, payload);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[{Sid(client)}] Error for opcode 0x{opcode:X4}: {ex.Message}");
                    await SendError(client, 500, "Internal server error");
                }
            }
            else
            {
                Console.WriteLine($"[{Sid(client)}] Unknown opcode: 0x{opcode:X4}");
                await SendError(client, 404, "Unknown opcode");
            }
        }
        
        private async Task SendError(ClientSession client, int code, string message)
        {
            var w = new BinaryPayloadWriter();
            w.WriteU32((uint)code);
            w.WriteString(message);
            await client.SendPacketAsync(Opcodes.S_ERROR, w.ToArray());
        }
        
        // ── Launcher handlers ──────────────────────────────────────────
        
        // L_HELLO: [version: string]
        private async Task HandleHello(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var version = r.ReadString();
            Console.WriteLine($"[{Sid(client)} Launcher] Hello v{version}");
            _launcherSession = client;
            
            // Get current pak manifest and send S_HELLO_OK
            // S_HELLO_OK: [count: u32][{name: string, sha256: string, size: u64, url: string}...]
            var manifest = await _pakScanner.ScanPaksAsync();
            var w = new BinaryPayloadWriter();
            w.WriteArrayCount((uint)manifest.Count);
            foreach (var pak in manifest)
            {
                w.WriteString(pak.Name);
                w.WriteString(pak.Sha256);
                w.WriteU64((ulong)pak.Size);
                w.WriteString(pak.Url);
            }
            await client.SendPacketAsync(Opcodes.S_HELLO_OK, w.ToArray());
        }
        
        // L_PAK_STATUS: [count: u32][{name: string, sha256: string, size: u64}...]
        // Server compares by name: if name matches but hash differs → send S_PAK_UPDATE with file bytes.
        // Server paks not present on client → also send.
        // After all updates → send S_PAK_OK.
        private async Task HandlePakStatus(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var count = r.ReadArrayCount();
            Console.WriteLine($"[{Sid(client)} Launcher] Pak status: {count} client files");
            
            // Parse client's pak list
            var clientPaks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (uint i = 0; i < count; i++)
            {
                var name = r.ReadString();
                var sha256 = r.ReadString();
                var size = r.ReadU64();
                clientPaks[name] = sha256;
            }
            
            // Scan server's paks directory
            var serverPaks = await _pakScanner.ScanPaksAsync();
            var toUpdate = new List<PakEntry>();
            
            foreach (var serverPak in serverPaks)
            {
                if (clientPaks.TryGetValue(serverPak.Name, out var clientHash))
                {
                    // Name matches — check hash
                    if (!serverPak.Sha256.Equals(clientHash, StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine($"[{Sid(client)} Launcher] Pak hash mismatch: {serverPak.Name} (client={clientHash[..8]}.. server={serverPak.Sha256[..8]}..)");
                        toUpdate.Add(serverPak);
                    }
                }
                else
                {
                    // Server has a pak the client doesn't have — send it
                    Console.WriteLine($"[{Sid(client)} Launcher] Pak missing on client: {serverPak.Name}");
                    toUpdate.Add(serverPak);
                }
            }
            
            if (toUpdate.Count == 0)
            {
                Console.WriteLine($"[{Sid(client)} Launcher] All paks up to date");
                await client.SendPacketAsync(Opcodes.S_PAK_OK, Array.Empty<byte>());
                return;
            }
            
            // Send each pak file in chunks: START → CHUNK* → END
            const int ChunkSize = 256 * 1024; // 256 KB per chunk
            Console.WriteLine($"[{Sid(client)} Launcher] Sending {toUpdate.Count} pak update(s)...");
            foreach (var pak in toUpdate)
            {
                var filePath = Path.Combine(_pakScanner.PaksDirectory, pak.Name);
                if (!File.Exists(filePath))
                {
                    Console.WriteLine($"[{Sid(client)} Launcher] WARNING: pak file not found on disk: {filePath}");
                    continue;
                }
                
                var fileInfo = new FileInfo(filePath);
                
                // S_PAK_UPDATE_START: [name: string, sha256: string, totalSize: u64]
                var startW = new BinaryPayloadWriter();
                startW.WriteString(pak.Name);
                startW.WriteString(pak.Sha256);
                startW.WriteU64((ulong)fileInfo.Length);
                await client.SendPacketAsync(Opcodes.S_PAK_UPDATE_START, startW.ToArray());
                
                // Stream file in chunks
                using var fs = File.OpenRead(filePath);
                var buffer = new byte[ChunkSize];
                long totalSent = 0;
                int bytesRead;
                while ((bytesRead = await fs.ReadAsync(buffer, 0, ChunkSize)) > 0)
                {
                    var chunkW = new BinaryPayloadWriter();
                    chunkW.WriteBytes(bytesRead == ChunkSize ? buffer : buffer[..bytesRead]);
                    await client.SendPacketAsync(Opcodes.S_PAK_UPDATE_CHUNK, chunkW.ToArray());
                    totalSent += bytesRead;
                }
                
                // S_PAK_UPDATE_END: (empty)
                await client.SendPacketAsync(Opcodes.S_PAK_UPDATE_END, Array.Empty<byte>());
                Console.WriteLine($"[{Sid(client)} Launcher] Sent pak: {pak.Name} ({totalSent} bytes, {(totalSent + ChunkSize - 1) / ChunkSize} chunks)");
            }
            
            // Signal all paks done
            await client.SendPacketAsync(Opcodes.S_PAK_OK, Array.Empty<byte>());
        }
        
        // L_PAK_VERIFY: [count: u32][{name: string, sha256: string}...]
        private async Task HandlePakVerify(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var count = r.ReadArrayCount();
            Console.WriteLine($"[{Sid(client)} Launcher] Pak verify: {count} files");
            
            var allValid = true;
            for (uint i = 0; i < count; i++)
            {
                var name = r.ReadString();
                var sha256 = r.ReadString();
                var isValid = await _pakScanner.VerifyPakAsync(name, sha256);
                if (!isValid)
                {
                    allValid = false;
                    break;
                }
            }
            
            if (allValid)
                await client.SendPacketAsync(Opcodes.S_PAK_OK, Array.Empty<byte>());
            else
                await SendError(client, 400, "Pak verification failed");
        }
        
        // L_GAME_ATTACHED: [pid: u32, exe_path: string]
        private async Task HandleGameAttached(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var pid = r.ReadU32();
            var exePath = r.ReadString();
            Console.WriteLine($"[{Sid(client)} Launcher] Game attached: PID {pid} ({exePath})");
            await Task.CompletedTask;
        }
        
        // L_MODULE_REQUEST: (empty payload)
        private async Task HandleModuleRequest(ClientSession client, byte[] payload)
        {
            Console.WriteLine($"[{Sid(client)} Launcher] Module request");
            
            var dllBytes = await _moduleService.GetModuleBytesAsync();
            // S_MODULE_DATA: [dll_bytes: bytes]
            var w = new BinaryPayloadWriter();
            w.WriteBytes(dllBytes);
            await client.SendPacketAsync(Opcodes.S_MODULE_DATA, w.ToArray());
        }
        
        // L_MODULE_RESULT: [success: bool, message: string]
        private async Task HandleModuleResult(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var success = r.ReadBool();
            var message = r.ReadString();
            Console.WriteLine($"[{Sid(client)} Launcher] Module result: {(success ? "OK" : "FAIL")} — {message}");
            await Task.CompletedTask;
        }
        
        // L_LOG: [level: string, msg: string]
        private async Task HandleLog(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var level = r.ReadString();
            var msg = r.ReadString();
            Console.WriteLine($"[{Sid(client)} Launcher] [{level}] {msg}");
            await Task.CompletedTask;
        }
        
        // ── Module handlers ────────────────────────────────────────────
        
        // M_HELLO: [pid: u32, version: string]
        private async Task HandleModuleHello(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var pid = r.ReadU32();
            var version = r.ReadString();
            Console.WriteLine($"[{Sid(client)} Module] Hello PID {pid} v{version}");
            
            // S_MODULE_OK: (empty)
            await client.SendPacketAsync(Opcodes.S_MODULE_OK, Array.Empty<byte>());
            
            // Notify the launcher that the module has connected
            var launcher = _launcherSession;
            if (launcher != null && launcher.IsConnected)
            {
                var w = new BinaryPayloadWriter();
                w.WriteU32(pid);
                w.WriteString(version);
                try { await launcher.SendPacketAsync(Opcodes.S_MODULE_CONNECTED, w.ToArray()); }
                catch { /* launcher may have disconnected */ }
            }
        }
        
        // M_HOOK_STATUS: [success: bool, count: u32, [{name: string, address: u64, ok: bool}...]]
        private async Task HandleHookStatus(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var success = r.ReadBool();
            var count = r.ReadArrayCount();
            Console.WriteLine($"[{Sid(client)} Module] Hook status: overall={success}, {count} hooks");
            for (uint i = 0; i < count; i++)
            {
                var name = r.ReadString();
                var addr = r.ReadU64();
                var ok = r.ReadBool();
                Console.WriteLine($"  [{Sid(client)}]   [{(ok ? "OK" : "FAIL")}] {name} @ 0x{addr:X}");
            }
            await Task.CompletedTask;
        }
        
        // M_ACE_LOG: [event: string, data: string, timestamp: u64]
        private async Task HandleAceLog(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var eventName = r.ReadString();
            var data = r.ReadString();
            var timestamp = r.ReadU64();
            Console.WriteLine($"[{Sid(client)} Module] ACE Log: {eventName} — {data} (t={timestamp})");
            await Task.CompletedTask;
        }
        
        // M_HEARTBEAT: [uptime_ms: u64]
        private async Task HandleHeartbeat(ClientSession client, byte[] payload)
        {
            var r = new BinaryPayloadReader(payload);
            var uptimeMs = r.ReadU64();
            Console.WriteLine($"[{Sid(client)} Module] Heartbeat: {uptimeMs}ms");
            
            // S_HEARTBEAT_ACK: (empty)
            await client.SendPacketAsync(Opcodes.S_HEARTBEAT_ACK, Array.Empty<byte>());
        }
    }
}