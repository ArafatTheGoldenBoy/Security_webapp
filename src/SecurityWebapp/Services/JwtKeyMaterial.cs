using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SecurityWebapp.Models;

namespace SecurityWebapp.Services;

public sealed class JwtKeyMaterial
{
    private readonly IReadOnlyDictionary<string, SecurityKey> _keysById;

    public JwtKeyMaterial(IOptions<JwtSettings> options)
    {
        var settings = options.Value;
        var prepared = Prepare(settings);

        _keysById = prepared.KeysById;
        ActiveKeyId = prepared.ActiveKeyId;
        ActiveSigningCredentials = prepared.ActiveSigningCredentials;
        ValidationKeys = prepared.ValidationKeys;
        AcceptedAlgorithms = prepared.AcceptedAlgorithms;
    }

    public string ActiveKeyId { get; }

    public SigningCredentials ActiveSigningCredentials { get; }

    public IReadOnlyCollection<SecurityKey> ValidationKeys { get; }

    public IReadOnlyCollection<string> AcceptedAlgorithms { get; }

    public SecurityKey? ResolveByKeyId(string? keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        return _keysById.TryGetValue(keyId, out var key) ? key : null;
    }

    private static PreparedJwtMaterial Prepare(JwtSettings settings)
    {
        var keys = new Dictionary<string, SecurityKey>(StringComparer.Ordinal);
        var algorithmsByKeyId = new Dictionary<string, string>(StringComparer.Ordinal);

        if (settings.KeyRing.Count == 0)
        {
            if (string.IsNullOrWhiteSpace(settings.SigningKey))
            {
                throw new InvalidOperationException("Jwt:SigningKey is required when Jwt:KeyRing is empty.");
            }

            var fallbackKeyId = string.IsNullOrWhiteSpace(settings.ActiveKeyId) ? "legacy-hs256" : settings.ActiveKeyId.Trim();
            keys[fallbackKeyId] = CreateSymmetricKey(settings.SigningKey);
            algorithmsByKeyId[fallbackKeyId] = SecurityAlgorithms.HmacSha256;
        }
        else
        {
            foreach (var keyDefinition in settings.KeyRing)
            {
                if (string.IsNullOrWhiteSpace(keyDefinition.KeyId))
                {
                    throw new InvalidOperationException("Jwt:KeyRing entries require KeyId.");
                }

                if (string.IsNullOrWhiteSpace(keyDefinition.Secret))
                {
                    throw new InvalidOperationException($"Jwt:KeyRing entry '{keyDefinition.KeyId}' requires Secret.");
                }

                var normalizedAlgorithm = NormalizeAlgorithm(keyDefinition.Algorithm);
                keys[keyDefinition.KeyId.Trim()] = CreateSymmetricKey(keyDefinition.Secret);
                algorithmsByKeyId[keyDefinition.KeyId.Trim()] = normalizedAlgorithm;
            }
        }

        var activeKeyId = ResolveActiveKeyId(settings, keys.Keys.ToArray());
        var activeKey = keys[activeKeyId];
        var activeAlgorithm = algorithmsByKeyId[activeKeyId];

        var acceptedAlgorithms = settings.AcceptedAlgorithms.Length == 0
            ? algorithmsByKeyId.Values.Distinct(StringComparer.Ordinal).ToArray()
            : settings.AcceptedAlgorithms.Select(NormalizeAlgorithm).Distinct(StringComparer.Ordinal).ToArray();

        return new PreparedJwtMaterial(
            keys,
            activeKeyId,
            new SigningCredentials(activeKey, activeAlgorithm),
            keys.Values.ToArray(),
            acceptedAlgorithms);
    }

    private static SecurityKey CreateSymmetricKey(string secret)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        if (keyBytes.Length < 32)
        {
            throw new InvalidOperationException("JWT signing secret must be at least 32 bytes.");
        }

        return new SymmetricSecurityKey(keyBytes);
    }

    private static string ResolveActiveKeyId(JwtSettings settings, IReadOnlyCollection<string> availableKeyIds)
    {
        var explicitActive = settings.ActiveKeyId?.Trim();
        if (!string.IsNullOrWhiteSpace(explicitActive) && availableKeyIds.Contains(explicitActive, StringComparer.Ordinal))
        {
            return explicitActive;
        }

        var activeFromRing = settings.KeyRing.FirstOrDefault(key => key.IsActive)?.KeyId?.Trim();
        if (!string.IsNullOrWhiteSpace(activeFromRing) && availableKeyIds.Contains(activeFromRing, StringComparer.Ordinal))
        {
            return activeFromRing;
        }

        var first = availableKeyIds.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(first))
        {
            throw new InvalidOperationException("No JWT signing keys are configured.");
        }

        return first;
    }

    private static string NormalizeAlgorithm(string? value)
    {
        return value?.Trim().ToUpperInvariant() switch
        {
            "HS256" => SecurityAlgorithms.HmacSha256,
            "HS384" => SecurityAlgorithms.HmacSha384,
            "HS512" => SecurityAlgorithms.HmacSha512,
            _ => throw new InvalidOperationException($"Unsupported JWT algorithm '{value}'.")
        };
    }

    private sealed record PreparedJwtMaterial(
        IReadOnlyDictionary<string, SecurityKey> KeysById,
        string ActiveKeyId,
        SigningCredentials ActiveSigningCredentials,
        IReadOnlyCollection<SecurityKey> ValidationKeys,
        IReadOnlyCollection<string> AcceptedAlgorithms);
}
