using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SecurityWebapp.Data;
using SecurityWebapp.Models;
using SecurityWebapp.Models.Auth;

namespace SecurityWebapp.Services;

public sealed class RefreshTokenService
{
    private readonly ApplicationDbContext _db;
    private readonly JwtSettings _settings;

    public RefreshTokenService(ApplicationDbContext db, IOptions<JwtSettings> options)
    {
        _db = db;
        _settings = options.Value;
    }

    public async Task<(string RawToken, RefreshToken Token)> CreateAsync(IdentityUser user, string? ipAddress)
    {
        var rawToken = GenerateToken();
        var token = new RefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = HashToken(rawToken),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_settings.RefreshTokenDays),
            CreatedByIp = ipAddress
        };

        _db.RefreshTokens.Add(token);
        await _db.SaveChangesAsync();
        return (rawToken, token);
    }

    public async Task<(RefreshToken OldToken, string NewRawToken, RefreshToken NewToken)?> RotateAsync(string rawToken, string? ipAddress)
    {
        var token = await FindByRawTokenAsync(rawToken);
        if (token is null || token.RevokedAt.HasValue || token.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return null;
        }

        var newRawToken = GenerateToken();
        var newToken = new RefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = token.UserId,
            TokenHash = HashToken(newRawToken),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_settings.RefreshTokenDays),
            CreatedByIp = ipAddress
        };

        token.RevokedAt = DateTimeOffset.UtcNow;
        token.ReplacedByTokenId = newToken.Id;
        token.RevokedByIp = ipAddress;
        token.ReasonRevoked = "Replaced by new token.";

        _db.RefreshTokens.Add(newToken);
        await _db.SaveChangesAsync();

        return (token, newRawToken, newToken);
    }

    public async Task<bool> RevokeAsync(string rawToken, string? ipAddress, string reason)
    {
        var token = await FindByRawTokenAsync(rawToken);
        if (token is null || token.RevokedAt.HasValue)
        {
            return false;
        }

        token.RevokedAt = DateTimeOffset.UtcNow;
        token.RevokedByIp = ipAddress;
        token.ReasonRevoked = reason;
        await _db.SaveChangesAsync();
        return true;
    }

    public async Task<RefreshToken?> FindByRawTokenAsync(string rawToken)
    {
        var hash = HashToken(rawToken);
        return await _db.RefreshTokens.FirstOrDefaultAsync(token => token.TokenHash == hash);
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return WebEncoders.Base64UrlEncode(bytes);
    }

    private static string HashToken(string rawToken)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexString(bytes);
    }
}
