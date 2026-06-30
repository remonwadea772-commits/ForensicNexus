using System.ComponentModel.DataAnnotations;

namespace ForensicNexusAPI.Models
{
    public class ScanSession
    {
        [Key]
        public int Id { get; set; }

        public int? UserId { get; set; }

        public int? CaseId { get; set; }

        [Required]
        [MaxLength(128)]
        public string ScanId { get; set; } = "";

        [MaxLength(50)]
        public string? Status { get; set; }

        public int Progress { get; set; }

        [MaxLength(100)]
        public string? Phase { get; set; }

        public bool ReadOnlyMode { get; set; }

        public DateTime? StartedAt { get; set; }

        public DateTime? CompletedAt { get; set; }

        public string? Error { get; set; }

        public string? InvestigationContextJson { get; set; }

        public string? SummaryJson { get; set; }

        public string? AnalysisText { get; set; }

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public DateTime? UpdatedAt { get; set; }

        public User? User { get; set; }

        public ForensicCase? Case { get; set; }

        public ScanReport? Report { get; set; }
    }
}
