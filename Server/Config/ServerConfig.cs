using System.Text.Json.Serialization;
using Server.Services;

namespace Server.Config
{
    public class ServerConfig
    {
        [JsonPropertyName("port")]
        public int Port { get; set; } = 7799;
        
        [JsonPropertyName("dll_path")]
        public string DllPath { get; set; } = "./module/ACE-Bypass.dll";
        
        [JsonPropertyName("paks_directory")]
        public string PaksDirectory { get; set; } = "./Paks";
        
        [JsonPropertyName("pak_base_url")]
        public string PakBaseUrl { get; set; } = "https://cdn.example.com/paks";
        
        [JsonPropertyName("pak_manifest")]
        public List<PakEntry>? PakManifest { get; set; }
        
        [JsonPropertyName("log_file")]
        public string LogFile { get; set; } = "./logs/server.log";
        
        [JsonPropertyName("log_level")]
        public string LogLevel { get; set; } = "Info";
    }
}