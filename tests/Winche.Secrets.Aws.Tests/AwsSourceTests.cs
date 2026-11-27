using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using Amazon.SimpleSystemsManagement;
using Amazon.SimpleSystemsManagement.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Testcontainers.LocalStack;
using Testcontainers.PostgreSql;
using Winche.Core;

namespace Winche.Secrets.Aws.Tests;

public sealed class AwsFixture : IAsyncLifetime
{
    public PostgreSqlContainer Postgres { get; } = new PostgreSqlBuilder("postgres:17-alpine").Build();
    public LocalStackContainer LocalStack { get; } = new LocalStackBuilder("localstack/localstack:4").Build();
    public async Task InitializeAsync() => await Task.WhenAll(Postgres.StartAsync(), LocalStack.StartAsync());
    public async Task DisposeAsync() { await Postgres.DisposeAsync(); await LocalStack.DisposeAsync(); }

    public async Task<string> NewDatabaseAsync()
    {
        var name = $"a{Guid.NewGuid():N}"[..20];
        await using var conn = new NpgsqlConnection(Postgres.GetConnectionString());
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand($"CREATE DATABASE {name}", conn);
        await cmd.ExecuteNonQueryAsync();
        return new NpgsqlConnectionStringBuilder(Postgres.GetConnectionString()) { Database = name }.ConnectionString;
    }
}

public class AwsSourceTests(AwsFixture aws) : IClassFixture<AwsFixture>
{
    private const string Region = "eu-west-2";
    private static readonly BasicAWSCredentials AppCredentials = new("test", "test");

    private async Task<SecretStore> Start(string? serviceUrl = null, string? db = null, string region = Region)
    {
        db ??= await aws.NewDatabaseAsync();
        var services = new ServiceCollection().AddLogging();
        services.AddWincheConfig(o => { o.ConnectionString = db; o.MasterKey = "a-master-key-that-is-long-enough-1234"; });
        services.AddWincheSecretsAws(o => { o.ServiceUrl = serviceUrl ?? aws.LocalStack.GetConnectionString(); o.AppCredentials = AppCredentials; o.DefaultRegion = region; });
        var sp = services.BuildServiceProvider();
        foreach (var h in sp.GetServices<IHostedService>()) await h.StartAsync(default);
        return sp.GetRequiredService<SecretStore>();
    }

    private AmazonSecretsManagerClient Sm() => new(AppCredentials, new AmazonSecretsManagerConfig { ServiceURL = aws.LocalStack.GetConnectionString(), AuthenticationRegion = Region });
    private AmazonSimpleSystemsManagementClient Ssm() => new(AppCredentials, new AmazonSimpleSystemsManagementConfig { ServiceURL = aws.LocalStack.GetConnectionString(), AuthenticationRegion = Region });

    [Fact]
    public async Task Secrets_manager_and_parameter_store_values_are_read_by_reference()
    {
        var secrets = await Start();
        var created = await Sm().CreateSecretAsync(new CreateSecretRequest { Name = "app/ses", SecretString = """{"accessKeyId":"AKIA1","secretAccessKey":"ses-secret"}""" });
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = "/app/keycloak/clientSecret", Value = "kc-secret", Type = ParameterType.SecureString });
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = "/app/plain", Value = "plain-value", Type = ParameterType.String });

        Assert.Equal(["aws-sm", "aws-ssm"], secrets.Sources.Select(s => s.Name).Order());
        await secrets.SetReferenceAsync("functions.secret.SES", SecretReference.Parse($"aws-sm:{created.ARN}#secretAccessKey"), "admin@x", allowAppCredentials: true);
        await secrets.SetReferenceAsync("functions.secret.SES_BY_NAME", SecretReference.Parse("aws-sm:app/ses#accessKeyId"), "admin@x", allowAppCredentials: true);
        await secrets.SetReferenceAsync("functions.secret.KC", SecretReference.Parse("aws-ssm:/app/keycloak/clientSecret"), "admin@x", allowAppCredentials: true);
        await secrets.SetReferenceAsync("functions.secret.PLAIN", SecretReference.Parse("aws-ssm:/app/plain"), "admin@x", allowAppCredentials: true);

        Assert.Equal("ses-secret", await secrets.GetAsync("functions.secret.SES"));
        Assert.Equal("AKIA1", await secrets.GetAsync("functions.secret.SES_BY_NAME"));
        Assert.Equal("kc-secret", await secrets.GetAsync("functions.secret.KC"));
        Assert.Equal("plain-value", await secrets.GetAsync("functions.secret.PLAIN"));

        // Missing ones say so; malformed ARNs are refused when set.
        var missing = await secrets.TestAsync(SecretReference.Parse("aws-ssm:/app/nothing"), true);
        Assert.Equal(("not-found", false), (missing.Code, missing.Ok));
        Assert.Contains("AWS Parameter Store has nothing at /app/nothing", missing.Problem);
        Assert.Equal("not-found", (await secrets.TestAsync(SecretReference.Parse("aws-sm:app/none"), true)).Code);
        await Assert.ThrowsAsync<SecretReferenceException>(() => secrets.SetReferenceAsync("x", SecretReference.Parse("aws-sm:arn:aws:s3:::bucket"), null, true));
        await Assert.ThrowsAsync<SecretReferenceException>(() => secrets.SetReferenceAsync("x", SecretReference.Parse("aws-ssm:/with space"), null, true));
    }

    [Fact]
    public async Task Without_its_own_key_a_project_may_not_read_with_the_apps_credentials_unless_allowed()
    {
        var secrets = await Start();
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = "/p/one", Value = "one", Type = ParameterType.SecureString });

        Assert.Equal("permission-denied", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            secrets.SetReferenceAsync("p.one", SecretReference.Parse("aws-ssm:/p/one"), "member@x", allowAppCredentials: false))).Code);

        // The project's own key (LocalStack takes any).
        await secrets.SetAsync(AwsProjectKey.SecretName, new AwsProjectKey("AKIAPROJECT", "project-secret", Region).ToJson(), "admin@x");
        await secrets.SetReferenceAsync("p.one", SecretReference.Parse("aws-ssm:/p/one"), "member@x", allowAppCredentials: false);
        Assert.Equal("one", await secrets.GetAsync("p.one"));

        // A key that isn't one says so.
        await secrets.SetAsync(AwsProjectKey.SecretName, "not json", "admin@x");
        Assert.Contains("accessKeyId", (await secrets.TestAsync("p.one")).Problem);
    }

    [Fact]
    public async Task Winche_keeps_a_secret_in_aws_replaces_it_there_and_deletes_it_there()
    {
        var secrets = await Start();
        // LocalStack checks no permissions: every right is there.
        Assert.Equal(new SecretSourceAccess(true, true, true, []), await secrets.AccessAsync("aws-sm", allowAppCredentials: true) with { Missing = [] });
        Assert.True((await secrets.AccessAsync("aws-ssm", allowAppCredentials: true)).Write);
        Assert.Equal(SecretSourceAccess.None, await secrets.AccessAsync("aws-sm", allowAppCredentials: false));   // the app's credentials, not allowed
        Assert.Empty((await Sm().ListSecretsAsync(new ListSecretsRequest())).SecretList.Where(x => x.Name.Contains("access-check")));   // the check made nothing

        // Secrets Manager: written there; only the reference is kept here.
        await secrets.SetInSourceAsync("functions.secret.MAIL", "aws-sm", "m-1", "admin@x", allowAppCredentials: true);
        var info = (await secrets.InfoAsync("functions.secret.MAIL"))!;
        Assert.True(info.Managed);
        Assert.StartsWith("arn:aws:secretsmanager:", info.Reference!.Locator);
        Assert.Equal("m-1", (await Sm().GetSecretValueAsync(new GetSecretValueRequest { SecretId = secrets.ManagedName("functions.secret.MAIL") })).SecretString);
        Assert.Equal("m-1", await secrets.GetAsync("functions.secret.MAIL"));
        // Replaced: a new version there.
        await secrets.SetInSourceAsync("functions.secret.MAIL", "aws-sm", "m-2", "admin@x", allowAppCredentials: true);
        Assert.Equal("m-2", (await Sm().GetSecretValueAsync(new GetSecretValueRequest { SecretId = secrets.ManagedName("functions.secret.MAIL") })).SecretString);
        // Removed: deleted there too (recoverable for a week).
        Assert.True(await secrets.DeleteAsync("functions.secret.MAIL"));
        await Assert.ThrowsAnyAsync<Amazon.Runtime.AmazonServiceException>(() => Sm().GetSecretValueAsync(new GetSecretValueRequest { SecretId = secrets.ManagedName("functions.secret.MAIL") }));
        // Kept there again within the week: restored, then written.
        await secrets.SetInSourceAsync("functions.secret.MAIL", "aws-sm", "m-3", "admin@x", allowAppCredentials: true);
        Assert.Equal("m-3", await secrets.GetAsync("functions.secret.MAIL"));
        // Deleting there with the app's credentials is for those allowed them.
        Assert.Equal("permission-denied", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            secrets.DeleteAsync("functions.secret.MAIL", keepInSource: false, allowAppCredentials: false))).Code);
        Assert.NotNull(await secrets.InfoAsync("functions.secret.MAIL"));   // nothing removed
        Assert.True(await secrets.DeleteAsync("functions.secret.MAIL", keepInSource: true, allowAppCredentials: false));   // here only

        // Written with the project's key, then the key removed: never deleted with the app's credentials.
        await secrets.SetAsync(AwsProjectKey.SecretName, new AwsProjectKey("AKIAPROJECT", "project-secret", Region).ToJson(), "admin@x");
        await secrets.SetInSourceAsync("functions.secret.OWNKEY", "aws-ssm", "o-1", "admin@x", allowAppCredentials: false);
        Assert.False((await secrets.InfoAsync("functions.secret.OWNKEY"))!.ViaAppCredentials);
        await secrets.DeleteAsync(AwsProjectKey.SecretName);
        Assert.Equal("permission-denied", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            secrets.DeleteAsync("functions.secret.OWNKEY", keepInSource: false, allowAppCredentials: true))).Code);
        await secrets.SetAsync("functions.secret.OWNKEY", "here now", "admin@x");   // replaced here: its copy there is left, not deleted with the app's
        Assert.Equal("o-1", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = "/" + secrets.ManagedName("functions.secret.OWNKEY"), WithDecryption = true })).Parameter.Value);

        // Two first writes at once: both kept (one Winche's version over the other's), never "unavailable".
        await Task.WhenAll(secrets.SetInSourceAsync("functions.secret.RACE", "aws-sm", "r-1", null, true), secrets.SetInSourceAsync("functions.secret.RACE", "aws-sm", "r-2", null, true));
        Assert.Contains(await secrets.GetAsync("functions.secret.RACE"), new[] { "r-1", "r-2" });

        // Removing never deletes what Winche didn't make (a key pointing elsewhere since, a name someone reused): it's left.
        await secrets.SetInSourceAsync("functions.secret.LEFT", "aws-ssm", "l-1", null, true);
        var leftName = (await secrets.InfoAsync("functions.secret.LEFT"))!.Reference!.Locator;
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = leftName, Value = "someone else's", Type = ParameterType.SecureString, Overwrite = true, Description = "Kept by Winche (another-installation)" });
        Assert.True(await secrets.DeleteAsync("functions.secret.LEFT"));
        Assert.Equal("someone else's", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = leftName, WithDecryption = true })).Parameter.Value);
        // One deleted in AWS already (scheduled there): removing it here still works.
        await secrets.SetInSourceAsync("functions.secret.GONE", "aws-sm", "g-1", null, true);
        await Sm().DeleteSecretAsync(new DeleteSecretRequest { SecretId = (await secrets.InfoAsync("functions.secret.GONE"))!.Reference!.Locator, RecoveryWindowInDays = 7 });
        Assert.True(await secrets.DeleteAsync("functions.secret.GONE"));

        // A secret or parameter someone made by hand at the name Winche would use is never written over.
        await Sm().CreateSecretAsync(new CreateSecretRequest { Name = secrets.ManagedName("functions.secret.HAND"), SecretString = "theirs" });
        Assert.Equal("failed-precondition", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            secrets.SetInSourceAsync("functions.secret.HAND", "aws-sm", "ours", null, true))).Code);
        Assert.Equal("theirs", (await Sm().GetSecretValueAsync(new GetSecretValueRequest { SecretId = secrets.ManagedName("functions.secret.HAND") })).SecretString);
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = "/" + secrets.ManagedName("functions.secret.HAND"), Value = "theirs", Type = ParameterType.SecureString });
        Assert.Equal("failed-precondition", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            secrets.SetInSourceAsync("functions.secret.HAND", "aws-ssm", "ours", null, true))).Code);

        // Parameter Store, by moving a value kept here: the copy here goes.
        await secrets.SetAsync("functions.secret.TOKEN", "t-1", "admin@x");
        await secrets.MoveToSourceAsync("functions.secret.TOKEN", "aws-ssm", "admin@x", allowAppCredentials: true);
        var moved = (await secrets.InfoAsync("functions.secret.TOKEN"))!;
        Assert.Equal(("aws-ssm", true), (moved.Reference!.Source, moved.Managed));
        Assert.Matches("^arn:aws:ssm:eu-west-2:[0-9]+:parameter/" + System.Text.RegularExpressions.Regex.Escape(secrets.ManagedName("functions.secret.TOKEN")) + "$", moved.Reference.Locator);   // kept by its ARN
        Assert.Equal("t-1", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = moved.Reference.Locator, WithDecryption = true })).Parameter.Value);
        // Set back to a value here: the parameter Winche kept goes.
        await secrets.SetAsync("functions.secret.TOKEN", "t-2", "admin@x");
        Assert.False((await secrets.InfoAsync("functions.secret.TOKEN"))!.Managed);
        await Assert.ThrowsAnyAsync<Amazon.Runtime.AmazonServiceException>(() => Ssm().GetParameterAsync(new GetParameterRequest { Name = moved.Reference.Locator }));
        // Only values kept here move; a reference set by hand is never deleted in AWS.
        await Assert.ThrowsAsync<SecretReferenceException>(() => secrets.MoveToSourceAsync("functions.secret.NONE", "aws-sm", null, true));
        await Ssm().PutParameterAsync(new PutParameterRequest { Name = "/theirs/key", Value = "k", Type = ParameterType.SecureString });
        await secrets.SetReferenceAsync("functions.secret.THEIRS", SecretReference.Parse("aws-ssm:/theirs/key"), "admin@x", allowAppCredentials: true);
        await secrets.DeleteAsync("functions.secret.THEIRS");
        Assert.Equal("k", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = "/theirs/key", WithDecryption = true })).Parameter.Value);
    }

    [Theory]
    [InlineData("AccessDeniedException", System.Net.HttpStatusCode.BadRequest, false)]
    [InlineData("AccessDenied", System.Net.HttpStatusCode.Forbidden, false)]
    [InlineData("ResourceNotFoundException", System.Net.HttpStatusCode.BadRequest, true)]
    [InlineData("ParameterNotFound", System.Net.HttpStatusCode.BadRequest, true)]
    [InlineData("ValidationException", System.Net.HttpStatusCode.BadRequest, true)]
    [InlineData("InvalidParameterException", System.Net.HttpStatusCode.BadRequest, true)]
    public async Task What_AWS_answers_a_harmless_call_says_whether_the_key_may(string code, System.Net.HttpStatusCode status, bool allowed) =>
        Assert.Equal(allowed, await AwsSecretsAccess.AllowedAsync(() => throw new Amazon.Runtime.AmazonServiceException("x") { ErrorCode = code, StatusCode = status }, "AWS"));

    [Theory]
    [InlineData("UnrecognizedClientException")]
    [InlineData("InvalidSignatureException")]
    [InlineData("ExpiredTokenException")]
    [InlineData("SomethingElse")]
    public async Task Credentials_AWS_doesnt_know_or_anything_unexpected_are_an_error_never_a_yes(string code) =>
        await Assert.ThrowsAsync<SecretReferenceException>(() => AwsSecretsAccess.AllowedAsync(
            () => throw new Amazon.Runtime.AmazonServiceException("x") { ErrorCode = code, StatusCode = System.Net.HttpStatusCode.BadRequest }, "AWS"));

    [Fact]
    public async Task AWS_out_of_reach_is_said_never_thrown_as_something_else()
    {
        var secrets = await Start("http://127.0.0.1:9");
        var access = await secrets.AccessAsync("aws-sm", allowAppCredentials: true, fresh: true);
        Assert.Equal((false, false), (access.Read, access.Write));
        Assert.Contains("reached", access.Problem);
        Assert.Equal("unavailable", (await Assert.ThrowsAsync<SecretReferenceException>(() => secrets.SetInSourceAsync("x.KEY", "aws-sm", "v", null, true))).Code);
        await secrets.SetAsync("x.VALUE", "v", null);
        Assert.Equal("unavailable", (await Assert.ThrowsAsync<SecretReferenceException>(() => secrets.MoveToSourceAsync("x.VALUE", "aws-ssm", null, true))).Code);
        Assert.Equal("v", await secrets.GetAsync("x.VALUE"));   // nothing changed here
    }

    [Fact]
    public async Task Two_installations_sharing_an_AWS_account_never_touch_each_others_secrets()
    {
        var staging = await Start();
        var prod = await Start();   // its own database: another installation, the same prefix
        await prod.SetInSourceAsync("functions.secret.SHARED", "aws-sm", "prod-value", null, true);
        await prod.SetInSourceAsync("functions.secret.SHARED_P", "aws-ssm", "prod-param", null, true);
        Assert.Equal("failed-precondition", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            staging.SetInSourceAsync("functions.secret.SHARED", "aws-sm", "staging-value", null, true))).Code);
        Assert.Equal("failed-precondition", (await Assert.ThrowsAsync<SecretReferenceException>(() =>
            staging.SetInSourceAsync("functions.secret.SHARED_P", "aws-ssm", "staging-param", null, true))).Code);
        Assert.Equal("prod-value", await prod.GetAsync("functions.secret.SHARED"));
        Assert.Equal("prod-param", await prod.GetAsync("functions.secret.SHARED_P"));
    }

    [Fact]
    public async Task A_reference_into_the_same_store_never_deletes_the_copy_it_may_name()
    {
        var secrets = await Start();
        await secrets.SetInSourceAsync("functions.secret.SAME", "aws-ssm", "s-1", null, true);
        var parameter = (await secrets.InfoAsync("functions.secret.SAME"))!.Reference!.Locator;
        // The same parameter, set by hand as a reference: it stays, read through the reference, no longer Winche's to manage.
        await secrets.SetReferenceAsync("functions.secret.SAME", SecretReference.Parse("aws-ssm:" + parameter), null, allowAppCredentials: true);
        Assert.Equal("s-1", await secrets.GetAsync("functions.secret.SAME"));
        Assert.False((await secrets.InfoAsync("functions.secret.SAME"))!.Managed);
    }

    [Fact]
    public async Task A_parameter_winche_kept_is_deleted_in_its_own_region_after_the_region_changes()
    {
        var db = await aws.NewDatabaseAsync();
        var before = await Start(db: db);
        await before.SetInSourceAsync("moved.KEY", "aws-ssm", "v1", null, allowAppCredentials: true);
        var locator = (await before.InfoAsync("moved.KEY"))!.Reference!.Locator;
        Assert.StartsWith("arn:aws:ssm:eu-west-2:", locator);   // where it is, region and all
        var name = locator[(locator.IndexOf(":parameter", StringComparison.Ordinal) + ":parameter".Length)..];
        Assert.Equal("v1", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = name, WithDecryption = true })).Parameter.Value);

        // The project's region changed since: kept here now, its copy in eu-west-2 still goes.
        var after = await Start(db: db, region: "us-east-1");
        Assert.Equal("v1", await after.GetAsync("moved.KEY"));   // read where it is
        await after.SetAsync("moved.KEY", "v2", null, allowAppCredentials: true);
        await Assert.ThrowsAsync<ParameterNotFoundException>(() => Ssm().GetParameterAsync(new GetParameterRequest { Name = name }));
        Assert.Empty(await after.LeftoversAsync());
    }

    [Fact]
    public async Task A_parameter_kept_by_name_before_arns_were_kept_isnt_deleted_when_the_next_write_names_it_by_arn()
    {
        var secrets = await Start();
        var managed = "/" + secrets.ManagedName("old.KEY");
        // As an earlier version left it: Winche's parameter, kept here by name.
        await secrets.SetInSourceAsync("old.KEY", "aws-ssm", "v1", null, allowAppCredentials: true);
        var db = (Npgsql.NpgsqlDataSource)typeof(SecretStore).GetField("_db", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(secrets)!;
        await using (var cmd = db.CreateCommand("UPDATE winche_secrets SET reference = 'aws-ssm:' || @n WHERE name = 'old.KEY'"))
        {
            cmd.Parameters.AddWithValue("n", managed);
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        }
        await secrets.SetInSourceAsync("old.KEY", "aws-ssm", "v2", null, allowAppCredentials: true);
        Assert.Equal("v2", (await Ssm().GetParameterAsync(new GetParameterRequest { Name = managed, WithDecryption = true })).Parameter.Value);
        Assert.Equal("v2", await secrets.GetAsync("old.KEY"));
    }
}
