using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecurityWebapp.Security;

namespace SecurityWebapp.Controllers.Api;

[ApiController]
[Route("api/[controller]")]
public sealed class SecureDataController : ControllerBase
{
    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanAddAndRead)]
    [HttpGet("secret")]
    public IActionResult GetSecret()
    {
        return Ok(new
        {
            message = "You are authorized to access protected data.",
            user = User.Identity?.Name ?? "unknown",
            at = DateTimeOffset.UtcNow
        });
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanModifyAndDelete)]
    [HttpGet("admin")]
    public IActionResult GetAdminData()
    {
        return Ok(new
        {
            message = "Admin-only data.",
            at = DateTimeOffset.UtcNow
        });
    }
}
