# SecretScanner

A command-line tool that finds secrets committed to .NET and Azure projects. Run it on a folder, or use it as a required pull request check in Azure DevOps.

> **Status:** early version. It matches text patterns today. Understanding C# code with Roslyn is planned.

```
appsettings.json:3 SQL-PASSWORD **** Password in a SQL connection string
src/Upload.cs:12 AZ-STORAGE-KEY QUFB**** Azure account key (Storage or Cosmos DB)
2 finding(s), 0 ignored, 0 error(s)
```

It runs locally and never tests a secret against a live service. Output shows at most the first 4 characters of a secret, and none of a SQL password.

## What it finds

| Rule | Finds |
|---|---|
| `AZ-STORAGE-KEY` | Azure Storage or Cosmos DB account keys after the name `AccountKey` |
| `AZ-KEY-GENERIC` | Values shaped like an Azure account key, with no name needed |
| `SQL-PASSWORD` | Passwords in SQL connection strings |
| `ENTRA-SECRET` | Microsoft Entra client secrets assigned to names like `clientSecret` |

Placeholders such as `<password>`, `{pwd}` and `$(DbPassword)` are skipped.

## Get started

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). From the root of this repo:

```
dotnet pack src/SecretScanner.Cli -o packages
dotnet tool install --global SecretScanner.Cli --add-source packages
secretscan path/to/folder
```

| Option | Purpose |
|---|---|
| `--changed-files <list>` | Scan only the files in this list, created with `git diff --name-only -z` |
| `--pr-comments` | Comment on the Azure DevOps pull request (only works inside a pipeline) |

| Exit code | Meaning |
|---|---|
| 0 | No secrets found |
| 1 | Secrets found |
| 2 | The scan or the pull request comments failed, so don't treat the result as clean |

Folder scans skip `.git`, `bin`, `obj` and binary files.

## Ignore a false alarm

Add a comment with the rule ID on the same line:

```csharp
var sample = "..."; // secretscan:ignore SQL-PASSWORD
```

Separate several rule IDs with commas. Ignored findings are still counted in the summary.

## Check pull requests in Azure DevOps

[`azure-pipelines.yml`](azure-pipelines.yml) scans the files changed in a pull request, comments on each finding with a suggested fix, and fails the build. It works with repos hosted in Azure Repos.

1. Create a pipeline from `azure-pipelines.yml`.
2. On the target branch, open **Branch policies > Build validation**, add the pipeline and set it to **Required**.
3. Give the build identity **Contribute to pull requests** on the repo.

To use it in another repo, publish the tool to a package feed and change the install step as described in the file.

## If it finds a real secret

1. **Rotate it first.** Deleting the line doesn't help, because the secret stays in the Git history.
2. Replace it with a managed identity, or read it from Azure Key Vault.

## Threat model

**Protects against:** developers committing a supported secret by accident.

**Does not protect against:**
- **Someone hiding a secret on purpose.** Encoding it, splitting it or adding an ignore comment gets past the scanner.
- **Changes to the check itself.** A pull request can edit the pipeline or the scanner. Install a published version and require reviewers for the pipeline file.
- **Secrets already in the Git history.** Only current files are scanned.

**Known gaps**
- SAS tokens and private keys are not supported yet.
- SQL connection strings split over several lines are missed.
- Client secrets passed directly to a method, with no name nearby, are missed.
- `AZ-KEY-GENERIC` can mistake an unlabelled SHA-512 hash for a key.

Missed secrets and false alarms have not been measured yet.

## Development

```
dotnet test
```

To add a rule, implement `ISecretRule`, add it to the list in `Program.cs`, and write tests for text that should and shouldn't match. Build fake secrets at runtime, as in `FakeSecrets.cs`. Never commit a real one.

The rules are based only on public documentation. This project is not affiliated with Microsoft.

## License

[MIT](LICENSE)
