using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SecurityWebapp.Models;
using SecurityWebapp.Models.Auth;

namespace SecurityWebapp.Services;

public sealed class JwtTokenService
{
    private readonly JwtSettings _settings;
    private readonly UserManager<IdentityUser> _userManager;
    private readonly JwtKeyMaterial _keyMaterial;

    public JwtTokenService(
        IOptions<JwtSettings> options,
        UserManager<IdentityUser> userManager,
        JwtKeyMaterial keyMaterial)
    {
        _settings = options.Value;
        _userManager = userManager;
        _keyMaterial = keyMaterial;
    }

    public async Task<AuthResponse> CreateTokenAsync(IdentityUser user)
    {
        var roles = await _userManager.GetRolesAsync(user);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            new(ClaimTypes.NameIdentifier, user.Id),
            new(JwtRegisteredClaimNames.Email, user.Email ?? string.Empty),
            new(ClaimTypes.Name, user.UserName ?? user.Email ?? string.Empty)
        };

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var expires = DateTimeOffset.UtcNow.AddMinutes(_settings.AccessTokenMinutes);

        var token = new JwtSecurityToken(
            issuer: _settings.Issuer,
            audience: _settings.Audience,
            claims: claims,
            expires: expires.UtcDateTime,
            signingCredentials: _keyMaterial.ActiveSigningCredentials);

        token.Header["kid"] = _keyMaterial.ActiveKeyId;

        var tokenValue = new JwtSecurityTokenHandler().WriteToken(token);

        return new AuthResponse
        {
            AccessToken = tokenValue,
            ExpiresAt = expires,
            UserName = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = roles.ToArray()
        };
    }
}
