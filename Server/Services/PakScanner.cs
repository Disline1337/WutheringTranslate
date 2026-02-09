using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Server.Services
{
    public class PakEntry
    {
        [JsonPropertyName("name")]
        public string Name { get; set; }
        
        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; }
        
        [JsonPropertyName("size")]
        public ulong Size { get; set; }
        
        [JsonPropertyName("url")]
        public string Url { get; set; }
    }
    
    public class PakScanner
    {
        private readonly string _paksDirectory;
        private readonly string _baseUrl;
        
        public string PaksDirectory => _paksDirectory;
        
        public PakScanner(string paksDirectory, string baseUrl = "https://cdn.example.com/paks")
        {
            _paksDirectory = paksDirectory;
            _baseUrl = baseUrl;
            
            if (!Directory.Exists(_paksDirectory))
            {
                Directory.CreateDirectory(_paksDirectory);
                Console.WriteLine($"Created Paks directory: {_paksDirectory}");
            }
        }
        
        public async Task<List<PakEntry>> ScanPaksAsync()
        {
            var entries = new List<PakEntry>();
            
            foreach (var file in Directory.GetFiles(_paksDirectory, "*.pak"))
            {
                var fileInfo = new FileInfo(file);
                var entry = await CreatePakEntryAsync(fileInfo);
                if (entry != null)
                {
                    entries.Add(entry);
                }
            }
            
            Console.WriteLine($"Scanned {entries.Count} pak files");
            return entries;
        }
        
        private async Task<PakEntry> CreatePakEntryAsync(FileInfo file)
        {
            try
            {
                var sha256 = await CalculateSHA256Async(file.FullName);
                
                return new PakEntry
                {
                    Name = file.Name,
                    Sha256 = sha256,
                    Size = (ulong)file.Length,
                    Url = $"{_baseUrl}/{file.Name}"
                };
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error processing {file.Name}: {ex.Message}");
                return null;
            }
        }
        
        private async Task<string> CalculateSHA256Async(string filePath)
        {
            using var sha256 = SHA256.Create();
            using var stream = File.OpenRead(filePath);
            var hash = await sha256.ComputeHashAsync(stream);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        
        public async Task<bool> VerifyPakAsync(string fileName, string expectedSha256)
        {
            var filePath = Path.Combine(_paksDirectory, fileName);
            if (!File.Exists(filePath))
                return false;
            
            var actualSha256 = await CalculateSHA256Async(filePath);
            return actualSha256.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase);
        }
    }
}