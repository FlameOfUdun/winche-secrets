# Winche.Secrets

The secrets of a Winche app or server: passwords, API keys and client secrets (a Keycloak sync's, an SMTP server's, a
storage bucket's, functions' own). Each is either:

- a **value**, encrypted with the master key (AES-256-GCM, bound to its name) in the project's PostgreSQL database
  (`winche_secrets`), beside Winche.Core's settings; or
- a **reference** to where it really lives, e.g. AWS Secrets Manager or Parameter Store, read when it's needed and kept
  for a few minutes (so a rotation there is picked up).

Code reads either the same way: `await secrets.GetAsync("smtp.password")`. The console sets, replaces and removes
secrets; it never reads them back.

## Install

```sh
dotnet add package Winche.Secrets
dotnet add package Winche.Secrets.Aws   # references to AWS Secrets Manager and Parameter Store
```

Winche.Auth, Winche.Storage, Winche.Webhooks, Winche.Assets and Winche.Functions depend on Winche.Secrets and add the
store themselves, so an app using them already has it: add it yourself to keep secrets of your own, or for the AWS
sources. It keeps secrets where Winche.Core keeps settings (`AddWincheConfig`, with a master key).

## Use

```csharp
builder.Services.AddWincheConfig(o => { o.ConnectionString = conn; o.MasterKey = config["Winche:MasterKey"]; });
builder.Services.AddWincheSecrets(o => o.CacheFor = TimeSpan.FromMinutes(5));   // packages that keep secrets add it themselves too
builder.Services.AddWincheSecretsAws();                                          // Winche.Secrets.Aws: aws-sm and aws-ssm references
```

## References

Written `source:locator[#field]`:

| | |
| --- | --- |
| `aws-sm:arn:aws:secretsmanager:eu-west-2:123456789012:secret:app/ses-AbCdEf#secretAccessKey` | a field of a JSON secret in AWS Secrets Manager (the ARN gives the region) |
| `aws-sm:app/ses` | the whole secret, by name (the region from the project's key or the app's default) |
| `aws-ssm:/app/keycloak/clientSecret` | a Parameter Store parameter (SecureStrings decrypted) |

```csharp
await secrets.SetReferenceAsync("functions.secret.SES_SECRET", SecretReference.Parse("aws-sm:app/ses#secretAccessKey"), by, allowAppCredentials: true);
var check = await secrets.TestAsync("functions.secret.SES_SECRET");   // { Ok, Problem }: never the value
```

**Credentials.** A source reads with the project's own key when it keeps one (AWS: the secret `secrets.source.aws`,
`{"accessKeyId", "secretAccessKey", "region"?}`), else with the app's own credentials (its role, environment or
profile). On a host serving several projects the app's credentials could read anything granted to the host, so
`SetReferenceAsync` refuses them unless `allowAppCredentials` (Winche Server: server admins only). A reference set with
the project's key is never read with the app's credentials later, even if the key is removed.

Other sources implement `ISecretSource` and register with `services.AddWincheSecretSource<T>()`.

## Keeping secrets in AWS

Winche can also put a secret in AWS itself, rather than keep it encrypted here: `SetInSourceAsync` writes the value to
Secrets Manager (`aws-sm`) or Parameter Store (`aws-ssm`, a SecureString) under `ManagedPrefix` and the secret's name
(`winche/MAIL_KEY`; a host serving several projects gives each its own, `winche/<project>/`), and keeps only the
reference. Replacing it writes a new version there; removing it deletes it there (Secrets Manager keeps it 7 days,
recoverable); setting it back to a value here deletes the copy in AWS. `MoveToSourceAsync` moves a value kept here.
References you set yourself are never written or deleted.

```csharp
var access = await secrets.AccessAsync("aws-sm", allowAppCredentials: false);   // { Read, Write, Delete, Missing, Problem }
if (access.Write) await secrets.SetInSourceAsync("functions.secret.MAIL_KEY", "aws-sm", value, by, allowAppCredentials: false);
```

`AccessAsync` finds what the key may do without changing anything: it asks about a name nobody has ("not found" means
allowed, "access denied" means not; creating is asked with a name AWS won't take, which relies on AWS checking
permission before the name), remembered for `AccessCheckFor` (5 minutes; an answer AWS couldn't give isn't kept). It's
a best guess: once AWS refuses a real write with a key, writing is no longer offered for that key until it changes. The key needs, on `arn:aws:secretsmanager:<region>:<account>:secret:winche/*`:
`secretsmanager:GetSecretValue`, `DescribeSecret`, `CreateSecret`, `TagResource` (Winche marks its own), `PutSecretValue`,
`RestoreSecret` (keeping one again within its week) and `DeleteSecret`; on `arn:aws:ssm:<region>:<account>:parameter/winche/*`: `ssm:GetParameter`,
`PutParameter`, `DeleteParameter`, and `ssm:DescribeParameters` (on `*`). A customer-managed KMS key for SecureStrings
also needs `kms:Encrypt`/`Decrypt`; the default `aws/ssm` key needs nothing more. `Missing` names what the key lacks.

Winche writes over and deletes only what this installation made itself (tagged `winche=<installation>` in Secrets
Manager, described "Kept by Winche (<installation>)" in Parameter Store; the installation's mark is made once and kept
with its secrets): one made by hand, or by another installation sharing the AWS account, is refused when writing and
left alone when removing, even if the key now points at another account or region. A reference set by hand into the
same store as a copy Winche kept never deletes that copy (it may be the same object, named another way). Deleting in Parameter Store is final; Secrets Manager
keeps a deleted secret 7 days. A host serving several projects deletes there with its own credentials only for those
allowed them (`DeleteAsync(name, keepInSource, allowAppCredentials)`).

## 2.2.0

- A copy Winche kept in a source (AWS) and no longer uses, that the source refuses to delete, is remembered
  (`winche_secret_leftovers`, added at start), logged, and deleted later: at start and after each write the source
  takes, as its first delete was allowed. One a secret uses again is never deleted. `LeftoversAsync` lists them.
- What a save replaces is read as it saves (under a lock on the name): two writes at once, into different sources,
  leave only the last one's copy. A copy written that couldn't then be saved here is deleted again (or remembered).
- Parameter Store copies Winche writes are kept by their ARN, so they're read and deleted in their own region after the
  project's region changes. Ones kept by name before are the same parameter (`ISecretWriter.SameObject`), never
  deleted as an old copy.
- A secret this master key can't read (another key saved it) is a `SecretReferenceException` (`failed-precondition`),
  as other secrets that can't be read are, so what reads it says so instead of failing outright.

## 2.1.0

- Keeping secrets in AWS (above): `ISecretWriter`, `SetInSourceAsync`, `MoveToSourceAsync`, `AccessAsync`,
  `SecretInfo.Managed`, `WincheSecretsOptions.ManagedPrefix`. A column is added to `winche_secrets` at start.

## Changing the master key

Deploy the new one as `MasterKey` and the old one in `PreviousMasterKeys`; on start every value still under the old
key is re-encrypted with the new one. References have nothing to re-encrypt.

## License

Elastic License 2.0
