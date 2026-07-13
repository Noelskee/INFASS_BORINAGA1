namespace INFASS_BORINAGA.Models
{
    /// <summary>
    /// Represents a registered account.
    /// CONFIDENTIALITY: the password is never stored in plain text — only a PBKDF2 hash
    /// together with the random salt that was used to produce it (see Services/PasswordHasher.cs).
    /// </summary>
    public class User
    {
        public int Id { get; set; }

        public string Name { get; set; } = string.Empty;

        public string Email { get; set; } = string.Empty;

        public string Gender { get; set; } = string.Empty;

        public int Age { get; set; }

        public string Address { get; set; } = string.Empty;

        public string Username { get; set; } = string.Empty;

        // Salted hash of the password (Base64) — safe to store.
        public string PasswordHash { get; set; } = string.Empty;

        // Random per-user salt (Base64) used when hashing the password.
        public string PasswordSalt { get; set; } = string.Empty;

        public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    }
}
