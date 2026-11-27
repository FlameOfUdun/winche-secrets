using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Winche.Core;

namespace Winche.Secrets;

public static class SecretsServiceCollectionExtensions
{
    /// <summary>
    /// Adds the secret store (<see cref="SecretStore"/>): secrets encrypted with the master key, in the database
    /// <c>AddWincheConfig</c> names (table <c>winche_secrets</c>). Packages that keep secrets (sign-in, storage locations,
    /// functions, webhooks) call it themselves; calling it again does nothing. Without <c>AddWincheConfig</c> the store
    /// is there but unavailable (<see cref="SecretStore.Available"/> false: nothing is set, nothing can be saved).
    /// </summary>
    public static IServiceCollection AddWincheSecrets(this IServiceCollection services) => services.AddWincheSecrets(null!);

    /// <inheritdoc cref="AddWincheSecrets(IServiceCollection)"/>
    /// <param name="configure">Options (how long values read through references are kept), applied whichever call added the store.</param>
    public static IServiceCollection AddWincheSecrets(this IServiceCollection services, Action<WincheSecretsOptions> configure)
    {
        var options = services.FirstOrDefault(d => d.ServiceType == typeof(WincheSecretsOptions))?.ImplementationInstance as WincheSecretsOptions;
        if (options is null)
        {
            options = new WincheSecretsOptions();
            services.AddSingleton(options);
            services.AddSingleton(sp => sp.GetService<WincheConfigOptions>() is { } config
                ? new SecretStore(sp.GetRequiredKeyedService<NpgsqlDataSource>(nameof(WincheConfigOptions)), config.MasterKey, config.PreviousMasterKeys,
                    sp.GetServices<ISecretSource>(), options, sp.GetService<TimeProvider>())
                : new SecretStore(null, null, sources: sp.GetServices<ISecretSource>(), options: options));
            services.AddHostedService<SecretsStartup>();
        }
        configure?.Invoke(options);
        return services;
    }

    /// <summary>
    /// Lets references read from <typeparamref name="T"/> (a source package's <c>AddWincheSecrets…()</c> calls this).
    /// Adds the secret store too. A source registered twice by name: the last one counts.
    /// </summary>
    public static IServiceCollection AddWincheSecretSource<T>(this IServiceCollection services) where T : class, ISecretSource
    {
        services.AddWincheSecrets();
        if (!services.Any(d => d.ServiceType == typeof(ISecretSource) && d.ImplementationType == typeof(T)))
            services.AddSingleton<ISecretSource, T>();
        return services;
    }
}

/// <summary>Makes the secrets table on start; after a master key change, moves the secrets to the current key.</summary>
internal sealed class SecretsStartup(SecretStore secrets, IServiceProvider services, ILogger<SecretsStartup> logger) : IHostedService
{
    internal static readonly string[] Steps =
    [
        """
            CREATE TABLE IF NOT EXISTS winche_secrets (
              name text PRIMARY KEY,
              ciphertext bytea NOT NULL,
              set_at timestamptz NOT NULL,
              set_by text NULL
            );
        """,
        // References: a row is a value (ciphertext) or where to read one (reference).
        """
            ALTER TABLE winche_secrets ALTER COLUMN ciphertext DROP NOT NULL;
            ALTER TABLE winche_secrets ADD COLUMN IF NOT EXISTS reference text NULL;
            ALTER TABLE winche_secrets ADD COLUMN IF NOT EXISTS app_credentials boolean NOT NULL DEFAULT false;
        """,
        // Kept in its source by Winche (written there, removed there).
        """
            ALTER TABLE winche_secrets ADD COLUMN IF NOT EXISTS managed boolean NOT NULL DEFAULT false;
        """,
        // Copies a source refused to delete: tried again (at start, after a write there).
        """
            CREATE TABLE IF NOT EXISTS winche_secret_leftovers (
              reference text PRIMARY KEY,
              app_credentials boolean NOT NULL,
              allow_app_credentials boolean NOT NULL,
              since timestamptz NOT NULL,
              error text NOT NULL
            );
        """,
    ];

    public async Task StartAsync(CancellationToken ct)
    {
        if (services.GetService<WincheConfigOptions>() is not { } config) return;   // no settings database: nothing to keep
        await WincheSchema.EnsureAsync(services.GetRequiredKeyedService<NpgsqlDataSource>(nameof(WincheConfigOptions)), "secrets", Steps, ct);
        if (config.PreviousMasterKeys.Count > 0)
        {
            var moved = await secrets.ReencryptAsync(ct);
            if (moved.Reencrypted > 0) logger.LogInformation("Re-encrypted {Count} secrets with the current master key.", moved.Reencrypted);
            if (moved.Unreadable > 0) logger.LogError("{Count} secrets can't be read with the current or any previous master key.", moved.Unreadable);
        }
        secrets.Logger ??= logger;
        // Copies a source refused to delete: tried again now (a start never fails over them).
        try
        {
            if (await secrets.RetryLeftoversAsync(ct) is > 0 and var deleted) logger.LogInformation("Deleted {Count} copies Winche had left in a secret source.", deleted);
        }
        catch (Exception e) when (e is not OperationCanceledException) { logger.LogWarning(e, "Copies Winche left in a secret source couldn't be tried again."); }
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}
