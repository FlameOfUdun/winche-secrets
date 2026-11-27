using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Amazon;
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using Amazon.SimpleSystemsManagement;
using Amazon.SimpleSystemsManagement.Model;
using Microsoft.Extensions.DependencyInjection;

namespace Winche.Secrets.Aws;

/// <summary>How the AWS sources reach AWS.</summary>
public sealed class WincheSecretsAwsOptions
{
    /// <summary>The region for references without one (a name rather than an ARN), when the project's key doesn't say. Else the SDK's default (AWS_REGION, the profile).</summary>
    public string? DefaultRegion { get; set; }

    /// <summary>The app's own credentials. Null: the SDK's default chain (the instance or task role, the environment, the profile).</summary>
    public AWSCredentials? AppCredentials { get; set; }

    /// <summary>Another endpoint for both services (LocalStack, a VPC endpoint). Null: AWS's.</summary>
    public string? ServiceUrl { get; set; }
}

/// <summary>A project's own AWS key, kept as the secret <c>secrets.source.aws</c>: <c>{"accessKeyId", "secretAccessKey", "region"?}</c>.</summary>
public sealed record AwsProjectKey(string AccessKeyId, string SecretAccessKey, string? Region = null)
{
    /// <summary>The secret it's kept under.</summary>
    public const string SecretName = SecretStore.SourcePrefix + "aws";

    /// <summary>What the console asks for.</summary>
    public static readonly SourceKey Form = new(SecretName, "AWS access key",
    [
        new("accessKeyId", "Access key ID"),
        new("secretAccessKey", "Secret access key", Secret: true),
        new("region", "Region", Required: false, Hint: "for secrets named without an ARN, e.g. eu-west-2"),
    ]);

    public string ToJson() => JsonSerializer.Serialize(new Dictionary<string, string?> { ["accessKeyId"] = AccessKeyId, ["secretAccessKey"] = SecretAccessKey, ["region"] = Region });

    /// <summary>Reads the stored JSON; null (and why) when it isn't a key.</summary>
    public static AwsProjectKey? Parse(string? json, out string? problem)
    {
        problem = null;
        try
        {
            var o = JsonDocument.Parse(json ?? "").RootElement;
            string? Get(string n) => o.ValueKind == JsonValueKind.Object && o.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            if (Get("accessKeyId") is { Length: > 0 } id && Get("secretAccessKey") is { Length: > 0 } secret)
                return new AwsProjectKey(id.Trim(), secret.Trim(), Get("region") is { Length: > 0 } r ? r.Trim() : null);
        }
        catch (JsonException) { }
        problem = "The project's AWS key is {\"accessKeyId\": …, \"secretAccessKey\": …, \"region\": …(optional)}.";
        return null;
    }
}

/// <summary>What both AWS sources share: credentials (the project's key, else the app's), regions, clients.</summary>
public sealed class AwsSecretsAccess(WincheSecretsAwsOptions options)
{
    private readonly ConcurrentDictionary<string, IAmazonSecretsManager> _sm = new();
    private readonly ConcurrentDictionary<string, IAmazonSimpleSystemsManagement> _ssm = new();

    internal async Task<AwsProjectKey?> ProjectKeyAsync(SecretSourceContext context, CancellationToken ct) =>
        await context.GetStoredAsync(AwsProjectKey.SecretName, ct) is { } json
            ? AwsProjectKey.Parse(json, out var problem) ?? throw new SecretReferenceException("failed-precondition", problem!)
            : null;

    private (AWSCredentials? Credentials, string? Region, string CacheKey) Use(AwsProjectKey? key, string? region)
    {
        region ??= key?.Region ?? options.DefaultRegion ?? FallbackRegionFactory.GetRegionEndpoint()?.SystemName;
        if (string.IsNullOrEmpty(region) && options.ServiceUrl is null)
            throw new SecretReferenceException("failed-precondition", "No AWS region: use the secret's ARN, give the project's AWS key a region, or set the app's default region.");
        return key is null
            ? (options.AppCredentials, region, $"app|{region}")
            : (new BasicAWSCredentials(key.AccessKeyId, key.SecretAccessKey), region, $"{key.AccessKeyId}|{key.SecretAccessKey.GetHashCode()}|{region}");
    }

    private T Config<T>(T config, string? region) where T : ClientConfig
    {
        config.Timeout = TimeSpan.FromSeconds(10);
        config.MaxErrorRetry = 2;
        if (options.ServiceUrl is not null) { config.ServiceURL = options.ServiceUrl; config.AuthenticationRegion = region ?? "us-east-1"; }
        else config.RegionEndpoint = RegionEndpoint.GetBySystemName(region);
        return config;
    }

    internal IAmazonSecretsManager SecretsManager(AwsProjectKey? key, string? region)
    {
        var (credentials, r, k) = Use(key, region);
        return _sm.GetOrAdd(k, _ => credentials is null
            ? new AmazonSecretsManagerClient(Config(new AmazonSecretsManagerConfig(), r))
            : new AmazonSecretsManagerClient(credentials, Config(new AmazonSecretsManagerConfig(), r)));
    }

    internal IAmazonSimpleSystemsManagement ParameterStore(AwsProjectKey? key, string? region)
    {
        var (credentials, r, k) = Use(key, region);
        return _ssm.GetOrAdd(k, _ => credentials is null
            ? new AmazonSimpleSystemsManagementClient(Config(new AmazonSimpleSystemsManagementConfig(), r))
            : new AmazonSimpleSystemsManagementClient(credentials, Config(new AmazonSimpleSystemsManagementConfig(), r)));
    }

    /// <summary>AWS's refusal as a reference error the console can show.</summary>
    internal static SecretReferenceException Explain(AmazonServiceException e, string title, string locator) => e switch
    {
        _ when e.ErrorCode is "ResourceNotFoundException" or "ParameterNotFound" || e.StatusCode == HttpStatusCode.NotFound
            || (e.ErrorCode == "InvalidRequestException" && e.Message.Contains("deletion", StringComparison.OrdinalIgnoreCase)) =>
            new SecretReferenceException("not-found", $"{title} has nothing at {locator} (or it's being deleted).", e),
        _ when e.ErrorCode is "AccessDeniedException" or "AccessDenied" or "UnrecognizedClientException" or "InvalidSignatureException"
            or "ExpiredTokenException" || e.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized =>
            new SecretReferenceException("permission-denied", $"{title} refused to read {locator}: {e.Message}", e),
        _ => new SecretReferenceException("unavailable", $"{title} couldn't read {locator}: {e.Message}", e),
    };

    /// <summary>AWS out of reach (refused connection, no answer in time), not a cancelled request.</summary>
    internal static bool Unreachable(Exception e, CancellationToken ct) =>
        e is HttpRequestException or System.Net.Sockets.SocketException || (e is TaskCanceledException && !ct.IsCancellationRequested);

    /// <summary>AWS refused for want of permission (the key may not do this).</summary>
    internal static bool Denied(AmazonServiceException e) =>
        e.ErrorCode is "AccessDeniedException" or "AccessDenied" || e.StatusCode == HttpStatusCode.Forbidden;

    /// <summary>AWS looked and found nothing: the call itself was allowed.</summary>
    internal static bool NotFound(AmazonServiceException e) =>
        e.ErrorCode is "ResourceNotFoundException" or "ParameterNotFound" || e.StatusCode == HttpStatusCode.NotFound;

    /// <summary>
    /// Whether the credentials may make a call, by making it where it changes nothing: on a name that isn't there
    /// ("not found": allowed), or a name AWS won't take ("invalid": allowed; AWS checks permission first).
    /// Credentials AWS doesn't know, or AWS unreachable: an error.
    /// </summary>
    internal static async Task<bool> AllowedAsync(Func<Task> call, string title, CancellationToken ct = default)
    {
        try { await call(); return true; }   // made after all (a service that checks nothing): allowed
        catch (AmazonServiceException e) when (e.ErrorCode is "UnrecognizedClientException" or "InvalidSignatureException" or "ExpiredTokenException"
            or "InvalidClientTokenId" or "SignatureDoesNotMatch" or "IncompleteSignature")
        {
            throw new SecretReferenceException("permission-denied", $"{title} doesn't know the key: {e.Message}", e);
        }
        catch (AmazonServiceException e) when (Denied(e)) { return false; }
        catch (AmazonServiceException e) when (NotFound(e) || e.ErrorCode is "InvalidParameterException" or "InvalidRequestException" or "ValidationException"
            or "ParameterPatternMismatchException") { return true; }
        catch (AmazonServiceException e) { throw new SecretReferenceException("unavailable", $"{title} couldn't be asked: {e.Message}", e); }
        // No credentials at all (none set, no role), or AWS out of reach: nothing can be said of the key.
        catch (AmazonClientException e) { throw new SecretReferenceException("failed-precondition", $"{title} can't be asked: {e.Message}", e); }
        catch (Exception e) when (Unreachable(e, ct))
        {
            throw new SecretReferenceException("unavailable", $"{title} can't be reached: {e.Message}", e);
        }
    }

    /// <summary>A name or value AWS won't take: the caller's to correct, not AWS being down.</summary>
    internal static bool Invalid(AmazonServiceException e) =>
        e.ErrorCode is "ValidationException" or "InvalidParameterException" or "ParameterPatternMismatchException";

    /// <summary>The region of an ARN (arn:aws:service:region:account:…), or null when <paramref name="locator"/> isn't one.</summary>
    internal static string? RegionOf(string locator, string service)
    {
        var parts = locator.Split(':');
        return parts.Length >= 6 && parts[0] == "arn" && parts[2] == service && parts[3].Length > 0 ? parts[3] : null;
    }
}

/// <summary><c>aws-sm:</c> a secret in AWS Secrets Manager, by ARN (its region) or name; its current version.</summary>
public sealed class AwsSecretsManagerSource(AwsSecretsAccess aws) : ISecretSource, ISecretWriter
{
    /// <summary>Days a secret Winche deletes can still be restored in AWS (Secrets Manager's recovery window).</summary>
    public const int RecoveryDays = 7;
    public string Name => "aws-sm";
    public string Title => "AWS Secrets Manager";
    public string LocatorHint => "a secret's ARN (arn:aws:secretsmanager:<region>:<account>:secret:<name>) or its name";
    public SourceKey Key => AwsProjectKey.Form;

    public string? Problem(string locator) => locator switch
    {
        _ when locator.Any(char.IsWhiteSpace) => $"'{locator}' isn't a secret's ARN or name: no spaces.",
        _ when locator.StartsWith("arn:", StringComparison.Ordinal) && AwsSecretsAccess.RegionOf(locator, "secretsmanager") is null =>
            $"'{locator}' isn't a Secrets Manager ARN (arn:aws:secretsmanager:<region>:<account>:secret:<name>).",
        _ => null,
    };

    public async Task<bool> UsesAppCredentialsAsync(SecretSourceContext context, CancellationToken ct) => await aws.ProjectKeyAsync(context, ct) is null;

    public async Task<string> ReadAsync(SecretReference reference, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.SecretsManager(await aws.ProjectKeyAsync(context, ct), AwsSecretsAccess.RegionOf(reference.Locator, "secretsmanager"));
        try
        {
            var got = await client.GetSecretValueAsync(new GetSecretValueRequest { SecretId = reference.Locator }, ct);
            return got.SecretString ?? throw new SecretReferenceException("failed-precondition", $"{Title}: {reference.Locator} holds binary data, not text.");
        }
        catch (AmazonServiceException e) { throw AwsSecretsAccess.Explain(e, Title, reference.Locator); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }

    public async Task<SecretSourceAccess> AccessAsync(string prefix, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.SecretsManager(await aws.ProjectKeyAsync(context, ct), null);
        var probe = prefix + ".winche-access-check-" + Guid.NewGuid().ToString("N");   // a name nobody has: the check changes nothing
        var read = await AwsSecretsAccess.AllowedAsync(() => client.GetSecretValueAsync(new GetSecretValueRequest { SecretId = probe }, ct), Title, ct);
        var put = await AwsSecretsAccess.AllowedAsync(() => client.PutSecretValueAsync(new PutSecretValueRequest { SecretId = probe, SecretString = "-" }, ct), Title, ct);
        // A name Secrets Manager won't take ('!'): refused for its name, or for want of permission, never made. A service
        // that makes it anyway gets it deleted again at once.
        var create = await AwsSecretsAccess.AllowedAsync(async () =>
        {
            var made = await client.CreateSecretAsync(new CreateSecretRequest { Name = probe + "!", SecretString = "-" }, ct);
            await client.DeleteSecretAsync(new DeleteSecretRequest { SecretId = made.ARN, ForceDeleteWithoutRecovery = true }, ct);
        }, Title, ct);
        var delete = await AwsSecretsAccess.AllowedAsync(() => client.DeleteSecretAsync(new DeleteSecretRequest { SecretId = probe, RecoveryWindowInDays = RecoveryDays }, ct), Title, ct);
        var describe = await AwsSecretsAccess.AllowedAsync(() => client.DescribeSecretAsync(new DescribeSecretRequest { SecretId = probe }, ct), Title, ct);
        var restore = await AwsSecretsAccess.AllowedAsync(() => client.RestoreSecretAsync(new RestoreSecretRequest { SecretId = probe }, ct), Title, ct);
        // Creating with its tag (how Winche marks its own) needs TagResource too.
        var tag = await AwsSecretsAccess.AllowedAsync(() => client.TagResourceAsync(new TagResourceRequest
        {
            SecretId = probe, Tags = [new Amazon.SecretsManager.Model.Tag { Key = "winche", Value = "check" }],
        }, ct), Title, ct);
        var missing = new List<string>();
        if (!read) missing.Add("secretsmanager:GetSecretValue");
        if (!describe) missing.Add("secretsmanager:DescribeSecret");
        if (!create) missing.Add("secretsmanager:CreateSecret");
        if (!put) missing.Add("secretsmanager:PutSecretValue");
        if (!restore) missing.Add("secretsmanager:RestoreSecret");
        if (!tag) missing.Add("secretsmanager:TagResource");
        if (!delete) missing.Add("secretsmanager:DeleteSecret");
        return new SecretSourceAccess(read, create && put && describe && restore && tag, delete && describe, missing);
    }

    public async Task<string> WriteAsync(string name, string value, string owner, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.SecretsManager(await aws.ProjectKeyAsync(context, ct), null);
        try
        {
            DescribeSecretResponse? there = null;
            try { there = await client.DescribeSecretAsync(new DescribeSecretRequest { SecretId = name }, ct); }
            catch (AmazonServiceException e) when (AwsSecretsAccess.NotFound(e)) { }
            if (there is null)
            {
                try
                {
                    return (await client.CreateSecretAsync(new CreateSecretRequest
                    {
                        Name = name, SecretString = value, Description = "Kept by Winche",
                        Tags = [new Amazon.SecretsManager.Model.Tag { Key = "winche", Value = owner }],
                    }, ct)).ARN;
                }
                // Made a moment ago by another write of the same secret: written over below, as Winche's.
                catch (AmazonServiceException e) when (e.ErrorCode == "ResourceExistsException")
                {
                    there = await client.DescribeSecretAsync(new DescribeSecretRequest { SecretId = name }, ct);
                }
            }
            // Only a secret Winche made is written over: one made by hand is someone else's.
            if (there.Tags?.Any(t => t.Key == "winche" && t.Value == owner) != true)
                throw new SecretReferenceException("failed-precondition", $"{Title} already has a secret {name} that Winche didn't make: remove or rename it there first.");
            // Removed by Winche earlier and still in its recovery window: restored, then written.
            if (there.DeletedDate is not null) await client.RestoreSecretAsync(new RestoreSecretRequest { SecretId = there.ARN }, ct);
            return (await client.PutSecretValueAsync(new PutSecretValueRequest { SecretId = there.ARN, SecretString = value }, ct)).ARN;
        }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Denied(e))
        {
            throw new SecretReferenceException("permission-denied", $"{Title} refused to keep {name}: the key needs secretsmanager:DescribeSecret, CreateSecret, TagResource, PutSecretValue and RestoreSecret there.", e);
        }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Invalid(e)) { throw new SecretReferenceException("invalid-argument", $"{Title} won't take it: {e.Message}", e); }
        catch (AmazonServiceException e) { throw new SecretReferenceException("unavailable", $"{Title} couldn't keep {name}: {e.Message}", e); }
        catch (AmazonClientException e) { throw new SecretReferenceException("failed-precondition", $"{Title} can't be used: {e.Message}", e); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }

    public async Task DeleteAsync(string locator, string owner, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.SecretsManager(await aws.ProjectKeyAsync(context, ct), AwsSecretsAccess.RegionOf(locator, "secretsmanager"));
        try
        {
            // Only a secret Winche made, and not one already on its way out.
            var there = await client.DescribeSecretAsync(new DescribeSecretRequest { SecretId = locator }, ct);
            if (there.DeletedDate is not null) return;
            if (there.Tags?.Any(t => t.Key == "winche" && t.Value == owner) != true) return;   // not Winche's: left there
            await client.DeleteSecretAsync(new DeleteSecretRequest { SecretId = there.ARN, RecoveryWindowInDays = RecoveryDays }, ct);
        }
        catch (AmazonServiceException e) when (AwsSecretsAccess.NotFound(e)) { }
        catch (AmazonServiceException e) when (e.ErrorCode == "InvalidRequestException" && e.Message.Contains("deletion", StringComparison.OrdinalIgnoreCase)) { }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Denied(e))
        {
            throw new SecretReferenceException("permission-denied", $"{Title} refused to delete {locator}: the key needs secretsmanager:DescribeSecret and DeleteSecret there.", e);
        }
        catch (AmazonServiceException e) { throw new SecretReferenceException("unavailable", $"{Title} couldn't delete {locator}: {e.Message}", e); }
        catch (AmazonClientException e) { throw new SecretReferenceException("failed-precondition", $"{Title} can't be used: {e.Message}", e); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }
}

/// <summary><c>aws-ssm:</c> a parameter in AWS Systems Manager Parameter Store, by name or ARN; SecureStrings decrypted.</summary>
public sealed class AwsParameterStoreSource(AwsSecretsAccess aws) : ISecretSource, ISecretWriter
{
    /// <summary>How Winche marks the parameters it made (their description): only those it writes over or deletes.</summary>
    /// <summary>How this installation marks the parameters it made (their description).</summary>
    private static string KeptBy(string owner) => $"Kept by Winche ({owner})";

    /// <summary>A parameter by its exact name (AWS may answer in pages, even an empty first one), or null.</summary>
    private static async Task<ParameterMetadata?> FindAsync(IAmazonSimpleSystemsManagement client, string name, CancellationToken ct)
    {
        string? next = null;
        do
        {
            var page = await client.DescribeParametersAsync(new DescribeParametersRequest
            {
                ParameterFilters = [new ParameterStringFilter { Key = "Name", Option = "Equals", Values = [name] }],
                NextToken = next,
            }, ct);
            if (page.Parameters?.FirstOrDefault(p => p.Name == name) is { } found) return found;
            next = page.NextToken;
        }
        while (!string.IsNullOrEmpty(next));
        return null;
    }

    /// <summary>A parameter's name from its name or ARN (<c>arn:aws:ssm:…:parameter/app/key</c> → <c>/app/key</c>).</summary>
    internal static string NameOf(string locator)
    {
        if (AwsSecretsAccess.RegionOf(locator, "ssm") is null) return locator;
        var at = locator.IndexOf(":parameter", StringComparison.Ordinal);
        return at < 0 ? locator : Parameter(locator[(at + ":parameter".Length)..]);
    }

    /// <summary>
    /// A name and an ARN with that name are one parameter (copies saved by name before ARNs were kept); two ARNs only
    /// when they're the same.
    /// </summary>
    public bool SameObject(string a, string b) =>
        a == b || ((AwsSecretsAccess.RegionOf(a, "ssm") is null || AwsSecretsAccess.RegionOf(b, "ssm") is null) && NameOf(a) == NameOf(b));

    /// <summary>Parameter names start with a slash: <c>/winche/my-project/MAIL_KEY</c>.</summary>
    private static string Parameter(string name) => name.StartsWith('/') ? name : "/" + name;
    public string Name => "aws-ssm";
    public string Title => "AWS Parameter Store";
    public string LocatorHint => "a parameter's name (/app/key) or ARN (arn:aws:ssm:<region>:<account>:parameter/app/key)";
    public SourceKey Key => AwsProjectKey.Form;

    public string? Problem(string locator) => locator switch
    {
        _ when locator.Any(char.IsWhiteSpace) => $"'{locator}' isn't a parameter's name or ARN: no spaces.",
        _ when locator.StartsWith("arn:", StringComparison.Ordinal) && AwsSecretsAccess.RegionOf(locator, "ssm") is null =>
            $"'{locator}' isn't a Parameter Store ARN (arn:aws:ssm:<region>:<account>:parameter/<name>).",
        _ => null,
    };

    public async Task<bool> UsesAppCredentialsAsync(SecretSourceContext context, CancellationToken ct) => await aws.ProjectKeyAsync(context, ct) is null;

    public async Task<string> ReadAsync(SecretReference reference, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.ParameterStore(await aws.ProjectKeyAsync(context, ct), AwsSecretsAccess.RegionOf(reference.Locator, "ssm"));
        try
        {
            var got = await client.GetParameterAsync(new GetParameterRequest { Name = reference.Locator, WithDecryption = true }, ct);
            return got.Parameter.Value;
        }
        catch (AmazonServiceException e) { throw AwsSecretsAccess.Explain(e, Title, reference.Locator); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }

    public async Task<SecretSourceAccess> AccessAsync(string prefix, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.ParameterStore(await aws.ProjectKeyAsync(context, ct), null);
        var probe = Parameter(prefix + ".winche-access-check-" + Guid.NewGuid().ToString("N"));
        var read = await AwsSecretsAccess.AllowedAsync(() => client.GetParameterAsync(new GetParameterRequest { Name = probe, WithDecryption = true }, ct), Title, ct);
        // A name Parameter Store won't take ('!'): refused for its name, or for want of permission, never made.
        var write = await AwsSecretsAccess.AllowedAsync(async () =>
        {
            await client.PutParameterAsync(new PutParameterRequest { Name = probe + "!", Value = "-", Type = ParameterType.SecureString, Overwrite = true }, ct);
            await client.DeleteParameterAsync(new DeleteParameterRequest { Name = probe + "!" }, ct);
        }, Title, ct);
        var delete = await AwsSecretsAccess.AllowedAsync(() => client.DeleteParameterAsync(new DeleteParameterRequest { Name = probe }, ct), Title, ct);
        var describe = await AwsSecretsAccess.AllowedAsync(() => client.DescribeParametersAsync(new DescribeParametersRequest
        {
            ParameterFilters = [new ParameterStringFilter { Key = "Name", Option = "Equals", Values = [probe] }],
        }, ct), Title, ct);
        var missing = new List<string>();
        if (!read) missing.Add("ssm:GetParameter");
        if (!describe) missing.Add("ssm:DescribeParameters");
        if (!write) missing.Add("ssm:PutParameter");
        if (!delete) missing.Add("ssm:DeleteParameter");
        return new SecretSourceAccess(read, write && describe, delete && describe, missing);
    }

    public async Task<string> WriteAsync(string name, string value, string owner, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.ParameterStore(await aws.ProjectKeyAsync(context, ct), null);
        var parameter = Parameter(name);
        try
        {
            // Only a parameter Winche made (its description says so) is written over: one made by hand is someone else's.
            var existing = await FindAsync(client, parameter, ct);
            if (existing is not null && existing.Description != KeptBy(owner))
                throw new SecretReferenceException("failed-precondition", $"{Title} already has a parameter {parameter} that Winche didn't make: remove or rename it there first.");
            // A new one is made without writing over anything (one made by hand a moment ago stays); Winche's own is replaced.
            await client.PutParameterAsync(new PutParameterRequest
            {
                Name = parameter, Value = value, Type = ParameterType.SecureString, Overwrite = existing is not null, Description = KeptBy(owner),
            }, ct);
            // Kept by its ARN: its region goes with it, so it's read and deleted there even after the project's region changes.
            if (existing?.ARN is { Length: > 0 } known) return known;
            try { return (await client.GetParameterAsync(new GetParameterRequest { Name = parameter }, ct)).Parameter?.ARN is { Length: > 0 } arn ? arn : parameter; }
            catch (AmazonServiceException) { return parameter; }   // written all the same: kept by name, as before
        }
        catch (AmazonServiceException e) when (e.ErrorCode == "ParameterAlreadyExists")
        {
            throw new SecretReferenceException("unavailable", $"{Title}'s {parameter} was made a moment ago by another write: try again.", e);
        }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Invalid(e)) { throw new SecretReferenceException("invalid-argument", $"{Title} won't take it: {e.Message}", e); }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Denied(e))
        {
            throw new SecretReferenceException("permission-denied", $"{Title} refused to keep {parameter}: the key needs ssm:DescribeParameters and PutParameter there.", e);
        }
        catch (AmazonServiceException e) { throw new SecretReferenceException("unavailable", $"{Title} couldn't keep {parameter}: {e.Message}", e); }
        catch (AmazonClientException e) { throw new SecretReferenceException("failed-precondition", $"{Title} can't be used: {e.Message}", e); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }

    public async Task DeleteAsync(string locator, string owner, SecretSourceContext context, CancellationToken ct)
    {
        var client = aws.ParameterStore(await aws.ProjectKeyAsync(context, ct), AwsSecretsAccess.RegionOf(locator, "ssm"));
        try
        {
            // Only a parameter Winche made: a name alone could be anyone's (another account or region, a key changed since).
            var name = NameOf(locator);
            if (await FindAsync(client, name, ct) is not { } there) return;
            if (there.Description != KeptBy(owner)) return;   // not this Winche's: left there
            await client.DeleteParameterAsync(new DeleteParameterRequest { Name = name }, ct);
        }
        catch (AmazonServiceException e) when (AwsSecretsAccess.NotFound(e)) { }
        catch (AmazonServiceException e) when (AwsSecretsAccess.Denied(e))
        {
            throw new SecretReferenceException("permission-denied", $"{Title} refused to delete {locator}: the key needs ssm:DescribeParameters and DeleteParameter there.", e);
        }
        catch (AmazonServiceException e) { throw new SecretReferenceException("unavailable", $"{Title} couldn't delete {locator}: {e.Message}", e); }
        catch (AmazonClientException e) { throw new SecretReferenceException("failed-precondition", $"{Title} can't be used: {e.Message}", e); }
        catch (Exception e) when (AwsSecretsAccess.Unreachable(e, ct)) { throw new SecretReferenceException("unavailable", $"{Title} can't be reached: {e.Message}", e); }
    }
}

public static class SecretsAwsServiceCollectionExtensions
{
    /// <summary>
    /// Lets secrets be references to AWS Secrets Manager (<c>aws-sm:&lt;ARN or name&gt;[#field]</c>) and Parameter Store
    /// (<c>aws-ssm:&lt;name or ARN&gt;[#field]</c>). Read with a project's own key when it keeps one
    /// (<see cref="AwsProjectKey"/>), else the app's credentials (only where setting the reference allowed it).
    /// </summary>
    public static IServiceCollection AddWincheSecretsAws(this IServiceCollection services, Action<WincheSecretsAwsOptions>? configure = null)
    {
        var options = new WincheSecretsAwsOptions();
        configure?.Invoke(options);
        services.AddSingleton(new AwsSecretsAccess(options));
        services.AddWincheSecretSource<AwsSecretsManagerSource>();
        services.AddWincheSecretSource<AwsParameterStoreSource>();
        return services;
    }
}
