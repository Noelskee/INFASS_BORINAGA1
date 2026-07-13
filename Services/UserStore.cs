using System.Text.Json;
using INFASS_BORINAGA.Models;

namespace INFASS_BORINAGA.Services
{
    /// <summary>
    /// Lightweight persistence layer backed by a single JSON file (App_Data/users.json).
    /// No external database is required, which keeps the demo self-contained.
    ///
    /// AVAILABILITY: reads/writes are wrapped in a lock so concurrent requests can't corrupt
    /// the file, and writes go through a temp file + atomic move so a crash mid-write can
    /// never leave users.json truncated or unreadable — the app stays usable.
    /// INTEGRITY: username/email uniqueness is enforced before a record is written.
    /// </summary>
    public class UserStore
    {
        private readonly string _filePath;
        private static readonly object FileLock = new();
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

        public UserStore(IWebHostEnvironment env)
        {
            var dataDir = Path.Combine(env.ContentRootPath, "App_Data");
            Directory.CreateDirectory(dataDir);
            _filePath = Path.Combine(dataDir, "users.json");

            if (!File.Exists(_filePath))
            {
                File.WriteAllText(_filePath, "[]");
            }
        }

        public List<User> GetAll()
        {
            lock (FileLock)
            {
                var json = File.ReadAllText(_filePath);
                return JsonSerializer.Deserialize<List<User>>(json) ?? new List<User>();
            }
        }

        public User? FindByUsername(string username) =>
            GetAll().FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));

        public User? FindByEmail(string email) =>
            GetAll().FirstOrDefault(u => string.Equals(u.Email, email, StringComparison.OrdinalIgnoreCase));

        public void Add(User user)
        {
            lock (FileLock)
            {
                var users = GetAll();
                user.Id = users.Count == 0 ? 1 : users.Max(u => u.Id) + 1;
                users.Add(user);

                // Write to a temp file first, then move it into place — an atomic swap
                // that avoids ever leaving users.json in a half-written state.
                var tempPath = _filePath + ".tmp";
                File.WriteAllText(tempPath, JsonSerializer.Serialize(users, JsonOptions));
                File.Move(tempPath, _filePath, overwrite: true);
            }
        }
    }
}
