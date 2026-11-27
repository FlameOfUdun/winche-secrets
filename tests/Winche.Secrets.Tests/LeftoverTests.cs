using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Winche.Core;
using Xunit;

namespace Winche.Secrets.Tests;

/// <summary>A source that keeps what's written and may refuse deletes (a policy that allows writing, not deleting).</summary>
public sealed class StubbornSource : ISecretSource, ISecretWriter
{
    public static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> Objects = new();
    public static bool RefuseDeletes;
    public string Name => "stubborn";
    public string Title => "Stubborn Vault";
    public string LocatorHint => "anything";
    public string? Problem(string locator) => null;
    public Task<bool> UsesAppCredentialsAsync(SecretSourceContext context, CancellationToken ct) => Task.FromResult(true);
    public Task<string> ReadAsync(SecretReference reference, SecretSourceContext context, CancellationToken ct) => Task.FromResult(Objects[reference.Locator]);
    public Task<SecretSourceAccess> AccessAsync(string prefix, SecretSourceContext context, CancellationToken ct) =>
        Task.FromResult(new SecretSourceAccess(true, true, true, []));
    public Task<string> WriteAsync(string name, string value, string owner, SecretSourceContext context, CancellationToken ct)
    {
        Objects[name] = value;
        return Task.FromResult(name);
    }
    public Task DeleteAsync(string locator, string owner, SecretSourceContext context, CancellationToken ct)
    {
        if (RefuseDeletes) throw new SecretReferenceException("permission-denied", "Stubborn Vault refused to delete it.");
        Objects.TryRemove(locator, out _);
        return Task.CompletedTask;
    }
}

/// <summary>A second source that keeps what's written (for two writes into different sources at once).</summary>
public sealed class OtherSource : ISecretSource, ISecretWriter
{
    public static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> Objects = new();
    public string Name => "other";
    public string Title => "Other Vault";
    public string LocatorHint => "anything";
    public string? Problem(string locator) => null;
    public Task<bool> UsesAppCredentialsAsync(SecretSourceContext context, CancellationToken ct) => Task.FromResult(true);
    public Task<string> ReadAsync(SecretReference reference, SecretSourceContext context, CancellationToken ct) => Task.FromResult(Objects[reference.Locator]);
    public Task<SecretSourceAccess> AccessAsync(string prefix, SecretSourceContext context, CancellationToken ct) =>
        Task.FromResult(new SecretSourceAccess(true, true, true, []));
    public Task<string> WriteAsync(string name, string value, string owner, SecretSourceContext context, CancellationToken ct)
    {
        Objects[name] = value;
        return Task.FromResult(name);
    }
    public Task DeleteAsync(string locator, string owner, SecretSourceContext context, CancellationToken ct)
    {
        Objects.TryRemove(locator, out _);
        return Task.CompletedTask;
    }
}

[Collection("postgres")]
public class LeftoverTests(PostgresFixture pg)
{
    private static async Task<ServiceProvider> Start(string db, string masterKey = "a-master-key-that-is-long-enough-1234")
    {
        var services = new ServiceCollection().AddLogging();
        services.AddWincheConfig(o => { o.ConnectionString = db; o.MasterKey = masterKey; });
        services.AddWincheSecretSource<StubbornSource>().AddWincheSecretSource<OtherSource>().AddWincheSecrets();
        var sp = services.BuildServiceProvider();
        foreach (var h in sp.GetServices<IHostedService>()) await h.StartAsync(default);
        return sp;
    }

    [Fact]
    public async Task A_copy_the_source_refused_to_delete_is_remembered_and_deleted_once_it_may_be_but_never_while_in_use()
    {
        var db = await pg.NewDatabaseAsync();
        StubbornSource.RefuseDeletes = false;
        await using (var sp = await Start(db))
        {
            var store = sp.GetRequiredService<SecretStore>();
            await store.SetInSourceAsync("mail.KEY", "stubborn", "v1", null, allowAppCredentials: true);
            var locator = Assert.Single(StubbornSource.Objects.Keys, k => k.Contains("mail.KEY"));

            // Kept here now, its copy there not deletable: the value changes all the same, and the copy is remembered.
            StubbornSource.RefuseDeletes = true;
            await store.SetAsync("mail.KEY", "v2", null, allowAppCredentials: true);
            Assert.Equal("v2", await store.GetAsync("mail.KEY"));
            Assert.True(StubbornSource.Objects.ContainsKey(locator));
            Assert.Equal([locator], (await store.LeftoversAsync()).Select(l => l.Reference.Locator));
        }

        // Allowed again: the next start deletes it, and forgets it.
        StubbornSource.RefuseDeletes = false;
        await using (var sp = await Start(db))
        {
            var store = sp.GetRequiredService<SecretStore>();
            Assert.DoesNotContain(StubbornSource.Objects.Keys, k => k.Contains("mail.KEY"));
            Assert.Empty(await store.LeftoversAsync());

            // A copy left behind and then written to again is in use: never deleted as a leftover.
            await store.SetInSourceAsync("mail.KEY", "stubborn", "v3", null, allowAppCredentials: true);
            StubbornSource.RefuseDeletes = true;
            await store.SetAsync("mail.KEY", "v4", null, allowAppCredentials: true);
            StubbornSource.RefuseDeletes = false;
            await store.SetInSourceAsync("mail.KEY", "stubborn", "v5", null, allowAppCredentials: true);
            Assert.Empty(await store.LeftoversAsync());
        }
        await using (var sp = await Start(db))
            Assert.Equal("v5", await sp.GetRequiredService<SecretStore>().GetAsync("mail.KEY"));
    }

    [Fact]
    public async Task Two_writes_into_different_sources_at_once_leave_only_the_last_ones_copy()
    {
        var db = await pg.NewDatabaseAsync();
        StubbornSource.RefuseDeletes = false;
        await using var one = await Start(db);
        await using var two = await Start(db);
        var first = one.GetRequiredService<SecretStore>();
        // The first write has looked at what it replaces (nothing) when the second lands, into the other source.
        first.BeforeSave = async () => await two.GetRequiredService<SecretStore>().SetInSourceAsync("race.KEY", "other", "theirs", null, allowAppCredentials: true);
        await first.SetInSourceAsync("race.KEY", "stubborn", "mine", null, allowAppCredentials: true);
        first.BeforeSave = null;
        Assert.Equal("mine", await first.GetAsync("race.KEY"));
        Assert.DoesNotContain(OtherSource.Objects.Keys, k => k.Contains("race.KEY"));   // the copy it replaced went
    }

    [Fact]
    public async Task A_copy_written_whose_reference_couldnt_be_saved_is_deleted_again()
    {
        var db = await pg.NewDatabaseAsync();
        await using var sp = await Start(db);
        var store = sp.GetRequiredService<SecretStore>();
        store.BeforeSave = () => throw new InvalidOperationException("The database went away.");
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.SetInSourceAsync("lost.KEY", "other", "v", null, allowAppCredentials: true));
        store.BeforeSave = null;
        Assert.DoesNotContain(OtherSource.Objects.Keys, k => k.Contains("lost.KEY"));
        Assert.Null(await store.InfoAsync("lost.KEY"));

        // One that's the same object a secret already uses (a new version of it) stays.
        await store.SetInSourceAsync("kept.KEY", "other", "v1", null, allowAppCredentials: true);
        store.BeforeSave = () => throw new InvalidOperationException("The database went away.");
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.SetInSourceAsync("kept.KEY", "other", "v2", null, allowAppCredentials: true));
        store.BeforeSave = null;
        Assert.Contains(OtherSource.Objects.Keys, k => k.Contains("kept.KEY"));
    }

    [Fact]
    public async Task Keeping_a_secret_in_a_source_with_another_master_key_is_a_reference_error_not_a_crash()
    {
        var db = await pg.NewDatabaseAsync();
        await using (var before = await Start(db))
            await before.GetRequiredService<SecretStore>().SetInSourceAsync("a.KEY", "other", "v", null, allowAppCredentials: true);   // the owner mark, made
        await using var after = await Start(db, "another-master-key-long-enough-56789");
        var e = await Assert.ThrowsAsync<SecretReferenceException>(() => after.GetRequiredService<SecretStore>().SetInSourceAsync("b.KEY", "other", "v", null, allowAppCredentials: true));
        Assert.Equal("failed-precondition", e.Code);
    }
}
