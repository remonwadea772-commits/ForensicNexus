using Microsoft.EntityFrameworkCore;
using ForensicNexusAPI.Models;

namespace ForensicNexusAPI.Data
{
    public class AppDbContext : DbContext
    {
        public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
        {
        }

        public DbSet<ChatMessage> ChatMessages { get; set; }
        public DbSet<User> Users { get; set; }
        public DbSet<ForensicCase> ForensicCases { get; set; }
        public DbSet<ScanSession> ScanSessions { get; set; }
        public DbSet<ScanReport> ScanReports { get; set; }


        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            modelBuilder.Entity<User>(entity =>
            {
                entity.Property(u => u.Email)
                    .HasMaxLength(100);

                entity.Property(u => u.FullName)
                    .HasMaxLength(100);

                entity.Property(u => u.OperatingSystem)
                    .HasMaxLength(50);

                entity.Property(u => u.DeviceName)
                    .HasMaxLength(100);

                entity.HasIndex(u => u.Email)
                    .IsUnique();
            });

            modelBuilder.Entity<ForensicCase>()
                .HasOne(c => c.User)
                .WithMany(u => u.ForensicCases)
                .HasForeignKey(c => c.UserId)
                .OnDelete(DeleteBehavior.NoAction);

            modelBuilder.Entity<ForensicCase>()
                .HasIndex(c => c.UserId);

            modelBuilder.Entity<ScanSession>()
                .HasIndex(s => s.ScanId)
                .IsUnique();

            modelBuilder.Entity<ScanSession>()
                .HasOne(s => s.User)
                .WithMany(u => u.ScanSessions)
                .HasForeignKey(s => s.UserId)
                .OnDelete(DeleteBehavior.NoAction);

            modelBuilder.Entity<ScanSession>()
                .HasOne(s => s.Case)
                .WithMany(c => c.ScanSessions)
                .HasForeignKey(s => s.CaseId)
                .OnDelete(DeleteBehavior.SetNull);

            modelBuilder.Entity<ScanSession>()
                .HasOne(s => s.Report)
                .WithOne(r => r.ScanSession)
                .HasForeignKey<ScanReport>(r => r.ScanSessionId)
                .OnDelete(DeleteBehavior.NoAction);

            modelBuilder.Entity<ScanSession>()
                .HasIndex(s => s.UserId);

            modelBuilder.Entity<ScanSession>()
                .HasIndex(s => s.CaseId);

            modelBuilder.Entity<ScanReport>()
                .HasIndex(r => r.ScanSessionId)
                .IsUnique();
        }
    }
}
