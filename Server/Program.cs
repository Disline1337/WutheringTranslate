using Server.Config;
using Server.Handlers;
using Server.Network;
using Server.Services;

namespace Server;

class Program
{
    static async Task Main(string[] args)
    {
        Console.WriteLine("WuWa Translation Tool Server v2.0");
        Console.WriteLine("===============================");
        
        // Load configuration
        var config = ConfigLoader.Load();
        LogService.Initialize(config.LogFile);
        LogService.Info($"Server starting on port {config.Port}");
        
        // Initialize services
        var pakScanner = new PakScanner(config.PaksDirectory, config.PakBaseUrl);
        var moduleService = new ModuleService(config.DllPath);
        var handlerRegistry = new HandlerRegistry(pakScanner, moduleService, config);
        
        // Start TCP server
        var server = new TcpServer(config.Port, handlerRegistry);
        
        // Handle console shutdown
        var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (s, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
            LogService.Info("Shutting down...");
        };
        
        try
        {
            // Scan paks BEFORE accepting clients
            var manifest = await pakScanner.ScanPaksAsync();
            LogService.Info($"Pak manifest: {manifest.Count} files");
            
            // Now start accepting connections
            await server.StartAsync();
            LogService.Info($"Listening on port {config.Port}");
            
            // Wait for shutdown
            await Task.Delay(Timeout.Infinite, cts.Token);
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown
        }
        catch (Exception ex)
        {
            LogService.Error($"Fatal error: {ex.Message}");
            Console.WriteLine(ex);
        }
        finally
        {
            await server.StopAsync();
            LogService.Info("Server stopped");
        }
    }
}