using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using SecurityWebapp.Models.Auth;
using SecurityWebapp.Security;
using SecurityWebapp.Services;

namespace SecurityWebapp.Controllers.Api;

[ApiController]
[Route("api/[controller]")]
[EnableRateLimiting("auth")]
public sealed class AuthController : ControllerBase
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly SignInManager<IdentityUser> _signInManager;
    private readonly JwtTokenService _tokenService;
    private readonly RefreshTokenService _refreshTokenService;
    private readonly IEmailSender _emailSender;
    private readonly AuditLogService _auditLog;

    public AuthController(
        UserManager<IdentityUser> userManager,
        SignInManager<IdentityUser> signInManager,
        JwtTokenService tokenService,
        RefreshTokenService refreshTokenService,
        IEmailSender emailSender,
        AuditLogService auditLog)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
        _refreshTokenService = refreshTokenService;
        _emailSender = emailSender;
        _auditLog = auditLog;
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanModifyAndDelete)]
    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterRequest request)
    {
        var user = new IdentityUser
        {
            UserName = request.Email,
            Email = request.Email
        };

        var result = await _userManager.CreateAsync(user, request.Password);
        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                errors = result.Errors.Select(error => error.Description)
            });
        }

        var addRoleResult = await _userManager.AddToRoleAsync(user, AppRoles.User);
        if (!addRoleResult.Succeeded)
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new { message = "User role could not be assigned." });
        }

        var code = await _userManager.GenerateEmailConfirmationTokenAsync(user);
        code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));
        var callbackUrl = Url.Page(
            "/Account/ConfirmEmail",
            pageHandler: null,
            values: new { area = "Identity", userId = user.Id, code },
            protocol: Request.Scheme);

        if (!string.IsNullOrWhiteSpace(user.Email) && callbackUrl is not null)
        {
            await _emailSender.SendEmailAsync(
                user.Email,
                "Confirm your email",
                $"Please confirm your account by <a href='{callbackUrl}'>clicking here</a>.");
        }

        await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "REGISTER", "Auth", "User registration completed.");

        return Accepted(new
        {
            message = "Registration successful. Please confirm your email before logging in."
        });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user is null)
        {
            await _auditLog.RecordAsync("unknown", request.Email, "LOGIN_FAILED", "Auth", "Unknown account.");
            return Unauthorized(new { message = "Invalid credentials." });
        }

        if (!await _userManager.IsEmailConfirmedAsync(user))
        {
            await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Email not confirmed.");
            return Unauthorized(new { message = "Email confirmation required." });
        }

        var result = await _signInManager.CheckPasswordSignInAsync(user, request.Password, lockoutOnFailure: true);
        if (result.IsLockedOut)
        {
            await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_BLOCKED", "Auth", "Account locked.");
            return StatusCode(StatusCodes.Status423Locked, new { message = "Account is locked. Try again later." });
        }

        if (!result.Succeeded)
        {
            await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Invalid password.");
            return Unauthorized(new { message = "Invalid credentials." });
        }

        var roles = await _userManager.GetRolesAsync(user);
        var requiresTwoFactor = roles.Contains(AppRoles.Admin) || roles.Contains(AppRoles.Security);

        if (requiresTwoFactor)
        {
            if (!user.TwoFactorEnabled)
            {
                await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Two-factor not enabled.");
                return Unauthorized(new { message = "Two-factor authentication must be enabled for this role." });
            }

            var hasAuthenticatorCode = !string.IsNullOrWhiteSpace(request.TwoFactorCode);
            var hasRecoveryCode = !string.IsNullOrWhiteSpace(request.RecoveryCode);

            if (!hasAuthenticatorCode && !hasRecoveryCode)
            {
                await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Two-factor code missing.");
                return Unauthorized(new { message = "Two-factor code required.", requiresTwoFactor = true });
            }

            if (hasAuthenticatorCode)
            {
                var sanitizedCode = request.TwoFactorCode!.Replace(" ", string.Empty).Replace("-", string.Empty);
                var valid = await _userManager.VerifyTwoFactorTokenAsync(
                    user,
                    TokenOptions.DefaultAuthenticatorProvider,
                    sanitizedCode);
                if (!valid)
                {
                    await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Invalid two-factor code.");
                    return Unauthorized(new { message = "Invalid two-factor code." });
                }
            }
            else if (hasRecoveryCode)
            {
                var recoveryResult = await _userManager.RedeemTwoFactorRecoveryCodeAsync(user, request.RecoveryCode!);
                if (!recoveryResult.Succeeded)
                {
                    await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_FAILED", "Auth", "Invalid recovery code.");
                    return Unauthorized(new { message = "Invalid recovery code." });
                }
            }
        }

        var token = await _tokenService.CreateTokenAsync(user);
        var (rawRefresh, refreshToken) = await _refreshTokenService.CreateAsync(user, HttpContext.Connection.RemoteIpAddress?.ToString());
        SetRefreshTokenCookie(rawRefresh, refreshToken.ExpiresAt);

        await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "LOGIN_SUCCESS", "Auth");
        token.RefreshTokenExpiresAt = refreshToken.ExpiresAt;
        token.Roles = roles.ToArray();
        return Ok(token);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme)]
    [HttpGet("me")]
    public async Task<ActionResult<UserInfoResponse>> Me()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
        {
            return Unauthorized();
        }

        var roles = await _userManager.GetRolesAsync(user);
        return Ok(new UserInfoResponse
        {
            UserId = user.Id,
            UserName = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = roles.ToArray()
        });
    }

    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh(RefreshRequest request)
    {
        var refreshToken = request.RefreshToken ?? Request.Cookies["refreshToken"];
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return Unauthorized(new { message = "Refresh token missing." });
        }

        var rotated = await _refreshTokenService.RotateAsync(refreshToken, HttpContext.Connection.RemoteIpAddress?.ToString());
        if (rotated is null)
        {
            return Unauthorized(new { message = "Invalid refresh token." });
        }

        var user = await _userManager.FindByIdAsync(rotated.Value.NewToken.UserId);
        if (user is null)
        {
            return Unauthorized(new { message = "User no longer exists." });
        }

        var accessToken = await _tokenService.CreateTokenAsync(user);
        SetRefreshTokenCookie(rotated.Value.NewRawToken, rotated.Value.NewToken.ExpiresAt);
        accessToken.RefreshTokenExpiresAt = rotated.Value.NewToken.ExpiresAt;
        accessToken.Roles = (await _userManager.GetRolesAsync(user)).ToArray();

        await _auditLog.RecordAsync(user.Id, user.Email ?? user.UserName ?? "unknown", "TOKEN_REFRESH", "Auth");
        return Ok(accessToken);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme)]
    [HttpPost("revoke")]
    public async Task<IActionResult> Revoke(RevokeRequest request)
    {
        var refreshToken = request.RefreshToken ?? Request.Cookies["refreshToken"];
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return BadRequest(new { message = "Refresh token missing." });
        }

        var success = await _refreshTokenService.RevokeAsync(
            refreshToken,
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            "User logout");

        Response.Cookies.Delete("refreshToken");

        if (success)
        {
            await _auditLog.RecordAsync(User, "TOKEN_REVOKE", "Auth");
        }

        return Ok(new { message = "Refresh token revoked." });
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanModifyAndDelete)]
    [HttpPost("assign-role")]
    public async Task<IActionResult> AssignRole(AssignRoleRequest request)
    {
        var role = request.Role.Trim();
        if (role != AppRoles.Admin && role != AppRoles.User && role != AppRoles.Security)
        {
            return BadRequest(new { message = "Role must be Admin, User, or Security." });
        }

        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user is null)
        {
            return NotFound(new { message = "User not found." });
        }

        if (!await _userManager.IsInRoleAsync(user, role))
        {
            var result = await _userManager.AddToRoleAsync(user, role);
            if (!result.Succeeded)
            {
                return BadRequest(new { errors = result.Errors.Select(error => error.Description) });
            }
        }

        await _auditLog.RecordAsync(
            User,
            "ASSIGN_ROLE",
            "IdentityUser",
            $"Assigned {role} role to {user.Email ?? user.UserName ?? user.Id}.");

        var roles = await _userManager.GetRolesAsync(user);
        return Ok(new
        {
            message = "Role assignment completed.",
            user = user.Email,
            roles
        });
    }

    private void SetRefreshTokenCookie(string token, DateTimeOffset expiresAt)
    {
        Response.Cookies.Append("refreshToken", token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Expires = expiresAt,
            Path = "/api/auth"
        });
    }
}
