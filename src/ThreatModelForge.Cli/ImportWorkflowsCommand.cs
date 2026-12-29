namespace ThreatModelForge.Cli
{
    using System;
    using System.IO;
    using ThreatModelForge.Engine;
    using ThreatModelForge.Formats;

    /// <summary>Creates a separate, self-contained native workflow review copy.</summary>
    internal static class ImportWorkflowsCommand
    {
        /// <summary>Embeds a matching ledger's navigation without overwriting existing files.</summary>
        /// <param name="args">Arguments after the verb.</param>
        /// <returns>Zero on success.</returns>
        public static int Run(string[] args)
        {
            CliArgs parsed = CliArgs.Parse(args, new[] { "ledger", "out" });
            string? ledger = parsed.Get("ledger"), output = parsed.Get("out");
            if (parsed.Help || parsed.UnknownFlags.Count != 0 || parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(ledger) || string.IsNullOrWhiteSpace(output))
            {
                Console.Error.WriteLine("Usage: tmforge import-workflows <source.tm7> --ledger <analysis.json> --out <new.tm7> [--json]");
                return parsed.Help ? 0 : 1;
            }

            if (!string.Equals(Path.GetExtension(output), ".tm7", StringComparison.OrdinalIgnoreCase) || File.Exists(output))
            {
                Console.Error.WriteLine("Choose a new .tm7 output file; import-workflows never overwrites an existing file.");
                return 1;
            }

            string input = parsed.Positionals[0];
            byte[] copy = WorkflowGuideImport.Embed(ReadBounded(input), ReadBounded(ledger));
            string full = Path.GetFullPath(output);
            string temporary = Path.Combine(Path.GetDirectoryName(full) ?? ".", ".tmforge-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(copy);
                }

                File.Move(temporary, full, overwrite: false);
            }
            finally
            {
                File.Delete(temporary);
            }

            if (parsed.Json)
            {
                CliJson.WriteEnvelope("import-workflows", new { input, output, bytes = copy.Length });
            }
            else
            {
                Console.Error.WriteLine("Created standalone workflow model: " + output);
            }

            return 0;
        }

        /// <summary>Reads one model or ledger within the native document size limit.</summary>
        /// <param name="path">The selected input path.</param>
        /// <returns>The input bytes, or an error if its length changes.</returns>
        internal static byte[] ReadBounded(string path)
        {
            using FileStream stream = File.OpenRead(path);
            if (stream.Length > JsonDocumentPreflight.MaxBytes)
            {
                throw new InvalidDataException("Workflow input exceeds the 8 MiB limit: " + path);
            }

            byte[] content = new byte[checked((int)stream.Length)];
            stream.ReadExactly(content);
            if (stream.ReadByte() != -1)
            {
                throw new IOException("Workflow input changed while reading: " + path);
            }

            return content;
        }
    }
}
