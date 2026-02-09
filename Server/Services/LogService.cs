namespace Server.Services
{
    public static class LogService
    {
        private static readonly object _lock = new object();
        private static string _logFile;
        
        public static void Initialize(string logFile)
        {
            _logFile = logFile;
            
            var directory = Path.GetDirectoryName(_logFile);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }
        
        public static void Log(string level, string message)
        {
            var timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            var logLine = $"[{timestamp}] [{level}] {message}";
            
            Console.WriteLine(logLine);
            
            if (!string.IsNullOrEmpty(_logFile))
            {
                lock (_lock)
                {
                    File.AppendAllText(_logFile, logLine + Environment.NewLine);
                }
            }
        }
        
        public static void Info(string message) => Log("INFO", message);
        public static void Warn(string message) => Log("WARN", message);
        public static void Error(string message) => Log("ERROR", message);
    }
}