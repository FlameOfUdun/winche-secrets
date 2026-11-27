using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Winche.Secrets;

/// <summary>A copy Winche kept in a source and no longer uses, that the source refused to delete: tried again later.</summary>
public sealed record SecretLeftover(SecretReference Reference, DateTimeOffset Since, string Error);

/// <summary>What the credentials a source would use may do there: read, write (create and update) and delete.</summary>
/// <param name="Missing">What's missing, in the source's terms (IAM actions), for the console to say.</param>
/// <param name="Problem">Why the source couldn't be asked (a key it doesn't know, no region, unreachable), or null.</param>
public sealed record SecretSourceAccess(bool Read, bool Write, bool Delete, IReadOnlyList<string> Missing, string? Problem = null)
{
    public static readonly SecretSourceAccess None = new(false, false, false, []);
}

/// <summary>
/// A source Winche can also keep secrets in (AWS Secrets Manager, Parameter Store): it writes a value under a name,
/// deletes it, and says what its credentials may do without changing anything.
/// </summary>
public interface ISecretWriter
{
    /// <summary>
    /// What the credentials may do under <paramref name="prefix"/>, found without changing anything (asking for what
    /// isn't there: "not found" means allowed, "access denied" means not).
    /// </summary>
    Task<SecretSourceAccess> AccessAsync(string prefix, SecretSourceContext context, CancellationToken ct);

    /// <summary>
    /// Writes <paramref name="value"/> as <paramref name="name"/> (made, or a new version), marked as
    /// <paramref name="owner"/>'s (this installation of Winche): the locator to read it by. One there that isn't
    /// <paramref name="owner"/>'s is never written over.
    /// </summary>
    Task<string> WriteAsync(string name, string value, string owner, SecretSourceContext context, CancellationToken ct);

    /// <summary>Whether two locators name the same object there (a name and its ARN): never both deleted as different copies.</summary>
    bool SameObject(string a, string b) => a == b;

    /// <summary>Deletes what <paramref name="locator"/> names if it's <paramref name="owner"/>'s (gone already, or someone else's: left).</summary>
    Task DeleteAsync(string locator, string owner, SecretSourceContext context, CancellationToken ct);
}

public sealed partial class SecretStore
{
    /// <summary>
    /// This installation's mark on what it keeps in a source: made once, kept with the secrets (so every server on one
    /// database shares it, and a new master key keeps it), never shown. Two installations in one AWS account never
    /// touch each other's.
    /// </summary>
    private const string OwnerName = SourcePrefix + "winche-installation";
    private string? _owner;

    private async Task<string> OwnerAsync(CancellationToken ct)
    {
        if (_owner is not null) return _owner;
        if (await GetStoredAsync(OwnerName, ct) is { Length: > 0 } kept) return _owner = kept;
        var made = "winche-" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8));
        await using (var cmd = Db.CreateCommand("""
            INSERT INTO winche_secrets (name, ciphertext, reference, app_credentials, managed, set_at, set_by) VALUES (@name, @c, NULL, false, false, now(), 'winche')
            ON CONFLICT (name) DO NOTHING
            """))
        {
            cmd.Parameters.AddWithValue("name", OwnerName);
            cmd.Parameters.AddWithValue("c", Seal(_key!, OwnerName, made));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        return _owner = await GetStoredAsync(OwnerName, ct) ?? made;   // another server's, if it was quicker
    }

    private readonly ConcurrentDictionary<string, (SecretSourceAccess Access, DateTimeOffset Until)> _access = new();

    /// <summary>
    /// Keys a real write was refused with (by source and key): their write right is taken as missing, whatever the
    /// check says, until the key changes — the check can't be sure AWS looks at permission before a name.
    /// </summary>
    private readonly ConcurrentDictionary<string, bool> _writeRefused = new();

    /// <summary>What the source's answers are remembered by: the source, whether the app's credentials are used, and the key.</summary>
    private async Task<string> AccessKeyAsync(ISecretSource source, bool viaApp, CancellationToken ct)
    {
        var stored = source.Key?.SecretName is { } keyName ? await GetStoredAsync(keyName, ct) : null;
        return $"{source.Name}|{viaApp}|{(stored is null ? "" : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(stored))))}";
    }

    /// <summary>The name a secret is kept under in a source: <see cref="WincheSecretsOptions.ManagedPrefix"/> and its name.</summary>
    public string ManagedName(string name) => _options.ManagedPrefix + name;

    /// <summary>
    /// What a project may do in <paramref name="sourceName"/> with the credentials it would use (its own key, else the
    /// app's where <paramref name="allowAppCredentials"/>): nothing when the source can't be used. Remembered for
    /// <see cref="WincheSecretsOptions.AccessCheckFor"/>; <paramref name="fresh"/> asks again.
    /// </summary>
    public async Task<SecretSourceAccess> AccessAsync(string sourceName, bool allowAppCredentials, bool fresh = false, CancellationToken ct = default)
    {
        if (!Available || !_sources.TryGetValue(sourceName, out var source)) return SecretSourceAccess.None;
        var viaApp = await source.UsesAppCredentialsAsync(Context, ct);
        if (viaApp && !allowAppCredentials) return SecretSourceAccess.None;
        var cacheKey = await AccessKeyAsync(source, viaApp, ct);
        if (fresh) _writeRefused.TryRemove(cacheKey, out _);   // asked again (a policy fixed since): the refusal is forgotten
        if (!fresh && _access.TryGetValue(cacheKey, out var held) && held.Until > _time.GetUtcNow()) return Refused(held.Access, cacheKey);
        SecretSourceAccess access;
        try
        {
            access = source is ISecretWriter writer ? await writer.AccessAsync(_options.ManagedPrefix, Context, ct)
                : new SecretSourceAccess(true, false, false, []);   // a source that only reads
        }
        catch (SecretReferenceException e) { access = SecretSourceAccess.None with { Problem = e.Message }; }   // no region, a key AWS doesn't know, unreachable
        if (access.Problem is null) _access[cacheKey] = (access, _time.GetUtcNow() + _options.AccessCheckFor);   // couldn't ask: ask again next time
        return Refused(access, cacheKey);
    }

    private SecretSourceAccess Refused(SecretSourceAccess access, string cacheKey)
    {
        // A key that may write but not read would keep a secret there it can't read back: never offered.
        if (access.Write && !access.Read) access = access with { Write = false };
        return access.Write && _writeRefused.ContainsKey(cacheKey) ? access with { Write = false, Missing = [.. access.Missing, "(a write was refused)"] } : access;
    }

    private async Task NoteWriteRefusedAsync(ISecretSource source, CancellationToken ct)
    {
        try { _writeRefused[await AccessKeyAsync(source, await source.UsesAppCredentialsAsync(Context, ct), ct)] = true; }
        catch (SecretReferenceException) { }
    }

    /// <summary>
    /// Keeps <paramref name="value"/> in <paramref name="sourceName"/> (under <see cref="ManagedName"/>), and
    /// <paramref name="name"/> becomes a reference to it, managed by Winche: replacing writes a new version there,
    /// removing deletes it there. Only the reference is kept here, never the value.
    /// </summary>
    public async Task SetInSourceAsync(string name, string sourceName, string value, string? by, bool allowAppCredentials, CancellationToken ct = default)
    {
        if (!Available) throw new InvalidOperationException(_db is null ? NoDatabase : "Secrets need a master key: set WincheConfigOptions.MasterKey (Winche.Core).");
        if (name.StartsWith(SourcePrefix, StringComparison.Ordinal))
            throw new SecretReferenceException("invalid-argument", "A source's own credentials are kept here as a value.");
        if (string.IsNullOrEmpty(value)) throw new ArgumentException("A secret can't be empty.", nameof(value));
        if (!_sources.TryGetValue(sourceName, out var source) || source is not ISecretWriter writer)
            throw new SecretReferenceException("invalid-argument", $"Winche can't keep secrets in '{sourceName}' here.");
        var viaApp = await source.UsesAppCredentialsAsync(Context, ct);
        if (viaApp && !allowAppCredentials)
            throw new SecretReferenceException("permission-denied", $"Keeping secrets in {source.Title} with this server's own credentials is for its admins: set the project's own key first.");
        var seen = await ManagedAsync(name, ct);   // a hint only (what the save replaces is read as it saves)
        string locator;
        try { locator = await writer.WriteAsync(ManagedName(name), value, await OwnerAsync(ct), Context, ct); }
        catch (SecretReferenceException e) when (e.Code == "permission-denied") { ForgetAccess(); await NoteWriteRefusedAsync(source, ct); throw; }
        var written = new SecretReference(sourceName, locator);
        Kept? before;
        try
        {
            if (BeforeSave is { } hook) await hook();
            before = await SaveReferenceAsync(name, written, viaApp, managed: true, by, ct);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Written there, but nothing here points at it: deleted again, unless it's the very copy in use (a new version).
            if (!(seen is not null && SameCopy(seen.Reference, written))) await DropWrittenAsync(new Kept(written, viaApp), allowAppCredentials);
            throw;
        }
        if (before is not null && !SameCopy(before.Reference, written)) await ForgetInSourceAsync(before, ct, allowAppCredentials);
        // The source took a write: copies it refused to delete before may go now (the write never waits on them).
        try { await RetryLeftoversAsync(ct); }
        catch (Exception e) when (e is not OperationCanceledException) { Logger?.LogWarning(e, "Copies Winche left in a secret source couldn't be tried again."); }
    }

    /// <summary>For tests: runs just before a copy written to a source is saved here (another write, a failure).</summary>
    internal Func<Task>? BeforeSave { get; set; }

    /// <summary>Whether a secret uses <paramref name="reference"/>'s copy (however its source names it).</summary>
    private async Task<bool> InUseAsync(SecretReference reference, CancellationToken ct)
    {
        await using var cmd = Db.CreateCommand("SELECT reference FROM winche_secrets WHERE starts_with(reference, @source)");
        cmd.Parameters.AddWithValue("source", reference.Source + ":");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            if (SecretReference.Parse(r.GetString(0), out _) is { } used && SameCopy(used, reference)) return true;
        return false;
    }

    /// <summary>Whether two references are the same copy in a source (as that source names it).</summary>
    private bool SameCopy(SecretReference a, SecretReference b) =>
        a.Source == b.Source && (a.Locator == b.Locator || (_sources.GetValueOrDefault(a.Source) is ISecretWriter w && w.SameObject(a.Locator, b.Locator)));

    /// <summary>A copy just written that can't be used: deleted there, or remembered as a leftover; never failing the caller more.</summary>
    private async Task DropWrittenAsync(Kept written, bool allowAppCredentials)
    {
        // Another write of the same secret may have saved this very copy meanwhile: then it stays. (Not known — the
        // database is away — it goes: nothing here pointed at it when this save was made.)
        try { if (await InUseAsync(written.Reference, CancellationToken.None)) return; } catch { }
        try { await DeleteInSourceAsync(written, CancellationToken.None, allowAppCredentials); }
        catch (Exception e)
        {
            Logger?.LogWarning(e, "Winche wrote {Reference} but couldn't save it here, nor delete it there: delete it there by hand if it stays.", written.Reference);
            try { await ForgetInSourceAsync(written, CancellationToken.None, allowAppCredentials); } catch { /* the database is away: logged above */ }
        }
    }

    /// <summary>Logs the copies a source refused to delete (they're named there, to delete by hand too). Set by AddWincheSecrets.</summary>
    internal ILogger? Logger { get; set; }

    /// <summary>The copies Winche kept in a source, no longer uses, and couldn't delete there yet.</summary>
    public async Task<IReadOnlyList<SecretLeftover>> LeftoversAsync(CancellationToken ct = default)
    {
        var list = new List<SecretLeftover>();
        if (_db is null) return list;
        await using var cmd = Db.CreateCommand("SELECT reference, since, error FROM winche_secret_leftovers ORDER BY since");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new SecretLeftover(SecretReference.Parse(r.GetString(0)), new DateTimeOffset(r.GetDateTime(1), TimeSpan.Zero), r.GetString(2)));
        return list;
    }

    /// <summary>
    /// Tries the leftover copies again (at start, and after each write a source takes), each as its first delete was
    /// allowed: deleted ones are forgotten, refused ones kept with why. A copy a secret uses again is never deleted.
    /// </summary>
    public async Task<int> RetryLeftoversAsync(CancellationToken ct = default)
    {
        if (_db is null) return 0;
        var references = new List<string>();
        await using (var cmd = Db.CreateCommand("SELECT reference FROM winche_secret_leftovers ORDER BY since"))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct)) references.Add(r.GetString(0));
        var deleted = 0;
        foreach (var reference in references)
        {
            // Claimed (taken off the list), then deleted only while no secret uses it, however the source names it
            // (a name, its ARN): one in use again is forgotten, never deleted.
            bool app, allow; DateTime since;
            await using (var claim = Db.CreateCommand("DELETE FROM winche_secret_leftovers WHERE reference = @r RETURNING app_credentials, allow_app_credentials, since"))
            {
                claim.Parameters.AddWithValue("r", reference);
                await using var r = await claim.ExecuteReaderAsync(ct);
                if (!await r.ReadAsync(ct)) continue;
                (app, allow, since) = (r.GetBoolean(0), r.GetBoolean(1), r.GetDateTime(2));
            }
            if (SecretReference.Parse(reference, out _) is not { } parsed || await InUseAsync(parsed, ct)) continue;
            try { await DeleteInSourceAsync(new Kept(SecretReference.Parse(reference), app), ct, allow); deleted++; }
            catch (SecretReferenceException e)
            {
                // Refused again: back on the list, with why.
                await using var back = Db.CreateCommand("""
                    INSERT INTO winche_secret_leftovers (reference, app_credentials, allow_app_credentials, since, error) VALUES (@r, @app, @allow, @since, @e)
                    ON CONFLICT (reference) DO NOTHING
                    """);
                back.Parameters.AddWithValue("r", reference);
                back.Parameters.AddWithValue("app", app);
                back.Parameters.AddWithValue("allow", allow);
                back.Parameters.AddWithValue("since", since);
                back.Parameters.AddWithValue("e", e.Message);
                await back.ExecuteNonQueryAsync(ct);
            }
        }
        return deleted;
    }

    /// <summary>Moves a value kept here into <paramref name="sourceName"/> (<see cref="SetInSourceAsync"/>); the encrypted copy here goes.</summary>
    public async Task MoveToSourceAsync(string name, string sourceName, string? by, bool allowAppCredentials, CancellationToken ct = default)
    {
        var value = await GetStoredAsync(name, ct)
            ?? throw new SecretReferenceException("failed-precondition", $"'{name}' isn't a value kept here: nothing to move.");
        await SetInSourceAsync(name, sourceName, value, by, allowAppCredentials, ct);
    }

    /// <summary>A secret Winche keeps in its source: where, and whether it was written with the app's own credentials; or null.</summary>
    private async Task<Kept?> ManagedAsync(string name, CancellationToken ct) =>
        await InfoAsync(name, ct) is { Managed: true, Reference: { } r } info ? new Kept(r, info.ViaAppCredentials) : null;

    private sealed record Kept(SecretReference Reference, bool ViaAppCredentials)
    {
        public override string ToString() => Reference.ToString();
    }

    /// <summary>
    /// Deletes a copy Winche kept. With the app's own credentials only when it was written with them, and the caller
    /// may use them: one written with a project's key (removed since) is never deleted with the host's.
    /// </summary>
    private async Task DeleteInSourceAsync(Kept kept, CancellationToken ct, bool allowAppCredentials = true)
    {
        var reference = kept.Reference;
        if (!_sources.TryGetValue(reference.Source, out var source) || source is not ISecretWriter writer)
            throw new SecretReferenceException("failed-precondition", $"'{reference}' is kept in a source this app can't delete from.");
        if (await source.UsesAppCredentialsAsync(Context, ct) && (!allowAppCredentials || !kept.ViaAppCredentials))
            throw new SecretReferenceException("permission-denied",
                $"Deleting {reference.Locator} from {source.Title} would use this server's own credentials: set the project's own key again, or remove it here only.");
        try { await writer.DeleteAsync(reference.Locator, await OwnerAsync(ct), Context, ct); }
        catch (SecretReferenceException e) when (e.Code == "permission-denied") { ForgetAccess(); throw; }
    }

    /// <summary>A copy Winche kept in a source and no longer uses: deleted there if it can be (it's no longer read either way).</summary>
    private async Task ForgetInSourceAsync(Kept? kept, CancellationToken ct, bool allowAppCredentials)
    {
        if (kept is null) return;
        try { await DeleteInSourceAsync(kept, ct, allowAppCredentials); }
        catch (SecretReferenceException e)
        {
            // Remembered, and tried again later (RetryLeftoversAsync); the change it came with stands.
            Logger?.LogWarning("Winche no longer uses {Reference}, but couldn't delete it there: {Why} It's tried again later; it can also be deleted there by hand.", kept.Reference, e.Message);
            await using var cmd = Db.CreateCommand("""
                INSERT INTO winche_secret_leftovers (reference, app_credentials, allow_app_credentials, since, error) VALUES (@r, @app, @allow, now(), @e)
                ON CONFLICT (reference) DO UPDATE SET app_credentials = excluded.app_credentials, allow_app_credentials = excluded.allow_app_credentials, error = excluded.error
                """);
            cmd.Parameters.AddWithValue("r", kept.Reference.ToString());
            cmd.Parameters.AddWithValue("app", kept.ViaAppCredentials);
            cmd.Parameters.AddWithValue("allow", allowAppCredentials);
            cmd.Parameters.AddWithValue("e", e.Message);
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }

    private void ForgetAccess() => _access.Clear();
}
