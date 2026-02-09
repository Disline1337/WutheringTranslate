using Server.Handlers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Server.Network
{
    public class TcpServer
    {
        private readonly TcpListener _listener;
        private readonly HandlerRegistry _handlerRegistry;
        private readonly ConcurrentDictionary<Guid, ClientSession> _clients = new();
        private CancellationTokenSource _cts;
        private Task _acceptTask;
        
        public IReadOnlyDictionary<Guid, ClientSession> Clients => _clients;
        
        public TcpServer(int port, HandlerRegistry handlerRegistry)
        {
            _listener = new TcpListener(IPAddress.Any, port);
            _handlerRegistry = handlerRegistry;
        }
        
        public async Task StartAsync()
        {
            _cts = new CancellationTokenSource();
            _listener.Start();
            Console.WriteLine($"Server listening on port {_listener.LocalEndpoint}");
            
            _acceptTask = AcceptClientsAsync(_cts.Token);
        }
        
        private async Task AcceptClientsAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    var tcpClient = await _listener.AcceptTcpClientAsync(cancellationToken);
                    var session = new ClientSession(tcpClient, _handlerRegistry);
                    
                    _clients[session.Id] = session;
                    Console.WriteLine($"Client connected: {session.Id}");
                    
                    // Start session (handles handshake and packet processing)
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await session.StartAsync();
                        }
                        finally
                        {
                            _clients.TryRemove(session.Id, out _);
                            Console.WriteLine($"Client disconnected: {session.Id}");
                            session.Dispose();
                        }
                    });
                }
                catch (Exception ex)
                {
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        Console.WriteLine($"Error accepting client: {ex.Message}");
                    }
                }
            }
        }
        
        public async Task StopAsync()
        {
            _cts?.Cancel();
            
            if (_acceptTask != null)
                await _acceptTask;
            
            foreach (var client in _clients.Values)
            {
                client.Dispose();
            }
            _clients.Clear();
            
            _listener.Stop();
            Console.WriteLine("Server stopped");
        }
        
        public ClientSession GetClient(Guid id) => _clients.TryGetValue(id, out var client) ? client : null;
    }
}