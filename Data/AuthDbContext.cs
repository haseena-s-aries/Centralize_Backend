using CentralAuthApi.Models;
using Microsoft.EntityFrameworkCore;

namespace CentralAuthApi.Data
{
    public class AuthDbContext : DbContext
    {
        public AuthDbContext(DbContextOptions<AuthDbContext> options)
            : base(options) { }

        public DbSet<User> Users { get; set; }
        public DbSet<EmployeeMaster> EmployeeMasters { get; set; } = null!;
        public DbSet<DevDoc> DevDocs { get; set; }

        public DbSet<BugReport> BugReports { get; set; }
        public DbSet<BugComment> BugComments { get; set; }
        public DbSet<BugAttachment> BugAttachments { get; set; }

        public DbSet<UserSession> UserSessions { get; set; } = null!;
        public DbSet<SoftwareDomain> SoftwareDomains { get; set; } = null!;
        public DbSet<UserActivityEvent> UserActivityEvents { get; set; } = null!;

        public DbSet<UserAppAccess> UserAppAccesses { get; set; }
        public DbSet<AppAccessRequest> AppAccessRequests { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            modelBuilder.Entity<UserSession>(e =>
            {
                e.HasKey(s => s.Id);
                e.HasOne(s => s.User)
                 .WithMany()
                 .HasForeignKey(s => s.UserId)
                 .OnDelete(DeleteBehavior.Cascade); // deleting a user deletes their sessions
                e.HasIndex(s => new { s.UserId, s.DeviceId });
                e.HasIndex(s => s.ExpiresAtUtc);
                // Rotation is guarded by this value: UPDATE ... WHERE TokenHash = @old.
                // Two simultaneous refreshes cannot both rotate the same token.
                e.Property(s => s.TokenHash).IsRequired().IsConcurrencyToken();
            });

            modelBuilder.Entity<SoftwareDomain>(e =>
            {
                e.HasKey(d => d.Id);
                e.Property(d => d.SoftwareName).IsRequired().HasMaxLength(150);
                e.Property(d => d.DomainUrl).IsRequired().HasMaxLength(450);
                e.Property(d => d.Status).IsRequired().HasMaxLength(20);
                e.Property(d => d.ExpiryDate).HasColumnType("date");
                e.HasIndex(d => d.DomainUrl).IsUnique();
            });

            modelBuilder.Entity<UserActivityEvent>(e =>
            {
                e.HasKey(a => a.Id);
                e.Property(a => a.Kind).IsRequired().HasMaxLength(20);
                e.Property(a => a.Module).HasMaxLength(60);
                e.HasOne(a => a.User).WithMany().HasForeignKey(a => a.UserId).OnDelete(DeleteBehavior.Cascade);
                e.HasIndex(a => new { a.OccurredAtUtc, a.UserId });
                e.HasIndex(a => new { a.UserId, a.Kind });
            });

            modelBuilder.Entity<UserAppAccess>().ToTable("UserAppAccess");
            modelBuilder.Entity<AppAccessRequest>().ToTable("AppAccessRequests");

            modelBuilder.Entity<BugReport>(e =>
            {
                e.HasKey(r => r.Id);
                e.Property(r => r.Title).IsRequired().HasMaxLength(200);
                e.Property(r => r.ReportedByName).IsRequired().HasMaxLength(200);
                e.Property(r => r.AppName).HasMaxLength(100);
                e.Property(r => r.Location).HasMaxLength(300);

                e.HasMany(r => r.Comments)
                 .WithOne(c => c.BugReport)
                 .HasForeignKey(c => c.BugReportId)
                 .OnDelete(DeleteBehavior.Cascade);

                e.HasMany(r => r.Attachments)
                 .WithOne(a => a.BugReport)
                 .HasForeignKey(a => a.BugReportId)
                 .OnDelete(DeleteBehavior.Cascade);

                e.HasIndex(r => r.Status);
                e.HasIndex(r => r.Priority);
                e.HasIndex(r => r.ReportedByUserId);
                e.HasIndex(r => r.AssignedToUserId);
            });

            modelBuilder.Entity<BugComment>(e =>
            {
                e.HasKey(c => c.Id);
                e.Property(c => c.AuthorName).IsRequired().HasMaxLength(200);
            });

            modelBuilder.Entity<User>(entity =>
            {
                entity.HasIndex(u => u.EmployeeId);
                entity.Property(u => u.FullName).IsRequired(false);
                entity.Property(u => u.Email).IsRequired(false);
                entity.Property(u => u.Username).IsRequired(false);
                entity.Property(u => u.PasswordHash).IsRequired(false);
                // ── Role and RequestedRole config REMOVED ──
                entity.Property(u => u.OTP).IsRequired(false);
                entity.Property(u => u.FieldName).IsRequired(false);
                entity.Property(u => u.EmployeeId).IsRequired(false);
            });

            modelBuilder.Entity<EmployeeMaster>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.HasIndex(e => e.EmployeeCode).IsUnique();
                entity.HasIndex(e => e.SourceUserId);
                entity.Property(e => e.Username).IsRequired(false);
                entity.Property(e => e.Credential).IsRequired(false);
                entity.Property(e => e.FullName).IsRequired(false);
                entity.Property(e => e.EmployeeCode).IsRequired(false);
                entity.Property(e => e.DivisionHead).IsRequired(false);
                entity.Property(e => e.Status).IsRequired(false);
                entity.Property(e => e.IsRegular).IsRequired(false);
                entity.Property(e => e.Designation).IsRequired(false);
                entity.Property(e => e.Gender).IsRequired(false);
                entity.Property(e => e.Doj).IsRequired(false);
                entity.Property(e => e.Email).IsRequired(false);
                entity.Property(e => e.Mobile).IsRequired(false);
                entity.Property(e => e.WhatsappNumber).IsRequired(false);
                entity.Property(e => e.EmpCompanyId).IsRequired(false);
                entity.Property(e => e.EmpDivisionId).IsRequired(false);
                entity.Property(e => e.EmpSubdivisionId).IsRequired(false);
                entity.Property(e => e.GroupId).IsRequired(false);
                entity.Property(e => e.WorkLocation).IsRequired(false);
                entity.Property(e => e.UserPhoto).IsRequired(false);
                entity.Property(e => e.Nationality).IsRequired(false);
            });
        }
    }
}
