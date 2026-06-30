using System;
using System.ComponentModel.DataAnnotations;

namespace ForensicNexusAPI.Models
{
    public class ChatMessage
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public string ChatId { get; set; } = "";

        [Required]
        public string UserId { get; set; } = "";

        [Required]
        public string Role { get; set; } = "";

        [Required]
        public string Content { get; set; } = "";

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}
