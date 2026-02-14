using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using SecurityWebapp.Models.Audit;
using SecurityWebapp.Models.Auth;
using SecurityWebapp.Models.Work;

namespace SecurityWebapp.Data;

public class ApplicationDbContext : IdentityDbContext, IDataProtectionKeyContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    public DbSet<WorkItem> WorkItems => Set<WorkItem>();

    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<WorkItem>()
            .HasIndex(item => item.CreatedAt);

        builder.Entity<AuditLog>()
            .HasIndex(log => log.OccurredAt);

        builder.Entity<AuditLog>()
            .HasIndex(log => log.UserId);

        builder.Entity<RefreshToken>()
            .HasIndex(token => token.UserId);

        builder.Entity<RefreshToken>()
            .HasIndex(token => token.TokenHash)
            .IsUnique();
    }
}
