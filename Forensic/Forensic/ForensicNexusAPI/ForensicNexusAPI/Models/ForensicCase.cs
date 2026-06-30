using System.ComponentModel.DataAnnotations;

namespace ForensicNexusAPI.Models
{
    public class ForensicCase
    {
        [Key]
        public int Id { get; set; }

        public int? UserId { get; set; }

        [Required]
        [MaxLength(200)]
        public string Title { get; set; } = "Forensic Investigation";

        public string? Issue { get; set; }

        [Required]
        [MaxLength(50)]
        public string Status { get; set; } = "Open";

        [MaxLength(50)]
        public string? Severity { get; set; }

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public DateTime? UpdatedAt { get; set; }

        public User? User { get; set; }

        public ICollection<ScanSession> ScanSessions { get; set; } = new List<ScanSession>();
    }
}
