using System.Text.Json;

namespace Server.Config
{
    public static class ConfigLoader
    {
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            WriteIndented = true
        };
        
        public static ServerConfig Load(string configPath = "config.json")
        {
            if (!File.Exists(configPath))
            {
                Console.WriteLine($"Config file not found: {configPath}, creating default...");
                var defaultConfig = new ServerConfig();
                Save(defaultConfig, configPath);
                return defaultConfig;
            }
            
            var json = File.ReadAllText(configPath);
            var config = JsonSerializer.Deserialize<ServerConfig>(json, _jsonOptions);
            
            if (config == null)
            {
                Console.WriteLine("Invalid config, using defaults");
                return new ServerConfig();
            }
            
            return config;
        }
        
        public static void Save(ServerConfig config, string configPath = "config.json")
        {
            var directory = Path.GetDirectoryName(configPath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }
            
            var json = JsonSerializer.Serialize(config, _jsonOptions);
            File.WriteAllText(configPath, json);
        }
    }
}