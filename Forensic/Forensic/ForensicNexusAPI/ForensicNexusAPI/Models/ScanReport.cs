using System.ComponentModel.DataAnnotations;

namespace ForensicNexusAPI.Models
{
    public class ScanReport
    {
        [Key]
        public int Id { get; set; }

        public int ScanSessionId { get; set; }

        [Required]
        [MaxLength(200)]
        public string ReportTitle { get; set; } = "Forensic Scan Report";

        public string? ReportJson { get; set; }

        public string? ReportText { get; set; }

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public ScanSession ScanSession { get; set; } = null!;
    }
}
