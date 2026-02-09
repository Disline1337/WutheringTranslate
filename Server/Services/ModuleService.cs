namespace Server.Services
{
    public class ModuleService
    {
        private readonly string _dllPath;
        private byte[] _cachedDllBytes;
        private DateTime _lastModified;
        
        public ModuleService(string dllPath)
        {
            _dllPath = dllPath;
        }
        
        public async Task<byte[]> GetModuleBytesAsync()
        {
            var fileInfo = new FileInfo(_dllPath);
            
            if (!fileInfo.Exists)
            {
                throw new FileNotFoundException($"Module DLL not found: {_dllPath}");
            }
            
            // Check if we need to reload the DLL
            if (_cachedDllBytes == null || fileInfo.LastWriteTime != _lastModified)
            {
                Console.WriteLine($"Loading module DLL from {_dllPath}");
                _cachedDllBytes = await File.ReadAllBytesAsync(_dllPath);
                _lastModified = fileInfo.LastWriteTime;
                Console.WriteLine($"Module DLL loaded: {_cachedDllBytes.Length} bytes");
            }
            
            return _cachedDllBytes;
        }
    }
}