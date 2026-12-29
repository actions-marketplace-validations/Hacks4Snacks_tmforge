namespace ThreatModelForge.Engine
{
    using System.Text.Json;
    using ThreatModelForge.Formats;

    /// <summary>Projects a Strider ledger onto a matching native document without changing its native contents.</summary>
    public static class WorkflowGuideImport
    {
        /// <summary>Creates a standalone native copy with only the declared review navigation from the ledger.</summary>
        /// <param name="content">Original native TM7 bytes.</param>
        /// <param name="ledger">UTF-8 Strider analysis ledger bytes.</param>
        /// <returns>A native model carrying the validated guide.</returns>
        public static byte[] Embed(byte[] content, byte[] ledger)
        {
            ArgumentNullException.ThrowIfNull(content);
            ArgumentNullException.ThrowIfNull(ledger);
            if (content.Length > JsonDocumentPreflight.MaxBytes || ledger.Length > JsonDocumentPreflight.MaxBytes)
            {
                throw new InvalidDataException("Model and workflow ledger must each fit the 8 MiB limit.");
            }

            PreflightResultDto check = DocumentPreflight.Inspect(content, Tm7Format.FormatId);
            if (!check.Success)
            {
                throw new InvalidDataException(string.Join(" ", check.Diagnostics.Select(item => item.Message)));
            }

            using JsonDocument document = JsonDocument.Parse(ledger);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("schemaVersion", out JsonElement version)
                || version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int number) || number != 1)
            {
                throw new InvalidDataException("Expected a version 1 Strider analysis ledger.");
            }

            TmForgeModelDto canvas = EngineService.ReadModel(content, Tm7Format.FormatId);
            Dictionary<string, string> pages = Items(root, "pages", optional: true).ToDictionary(page => Text(page, "id"), page => Text(page, "name"), StringComparer.Ordinal);
            Dictionary<string, string?> elements = Items(root, "elements").ToDictionary(item => Text(item, "id"), item => pages.Count == 0 ? null : Text(item, "pageId"), StringComparer.Ordinal);
            Dictionary<string, string> evidence = Items(root, "evidence").ToDictionary(item => Text(item, "id"), item => Text(item, "type"), StringComparer.Ordinal);
            Dictionary<string, (WorkflowBindingDto Binding, string Label)> inventory = new Dictionary<string, (WorkflowBindingDto, string)>(StringComparer.Ordinal);
            foreach (TmForgeDiagramDto page in canvas.Diagrams ?? Array.Empty<TmForgeDiagramDto>())
            {
                Dictionary<string, string> aliases = (page.Elements ?? Array.Empty<TmForgeElementDto>()).ToDictionary(item => item.Id, item => Alias(item.Properties, item.Id), StringComparer.Ordinal);
                foreach (TmForgeFlowDto flow in page.Flows ?? Array.Empty<TmForgeFlowDto>())
                {
                    string id = Alias(flow.Properties, flow.Id);
                    if (!aliases.TryGetValue(flow.Source, out string? source) || !aliases.TryGetValue(flow.Target, out string? target)
                        || !inventory.TryAdd(id, (new WorkflowBindingDto { Source = source, Target = target, Sheet = page.Name }, flow.Name ?? string.Empty)))
                    {
                        throw new InvalidDataException($"Missing endpoint or ambiguous flow identity: {id}.");
                    }
                }
            }

            if (pages.Count == 0 && inventory.Values.Select(item => item.Binding.Sheet).Distinct().Skip(1).Any())
            {
                throw new InvalidDataException("The ledger must identify the sheets of this multi-sheet model.");
            }

            HashSet<string> matched = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement declaration in Items(root, "flows"))
            {
                string id = Text(declaration, "id"), source = Text(declaration, "sourceId"), target = Text(declaration, "targetId"), label = Text(declaration, "name");
                string display = declaration.TryGetProperty("displayId", out _) ? Text(declaration, "displayId") : id;
                if (!matched.Add(id) || !inventory.TryGetValue(id, out var actual) || actual.Binding.Source != source || actual.Binding.Target != target
                    || (actual.Label != label && actual.Label != display + ": " + label) || !elements.TryGetValue(source, out string? page)
                    || !elements.TryGetValue(target, out string? targetPage) || page != targetPage
                    || (page != null && (!pages.TryGetValue(page, out string? sheet) || sheet != actual.Binding.Sheet)))
                {
                    throw new InvalidDataException($"Workflow ledger flow {id} does not match the model's identity, direction, sheet or label.");
                }
            }

            if (matched.Count != inventory.Count)
            {
                throw new InvalidDataException("The workflow ledger and model have different flow inventories.");
            }

            Dictionary<string, WorkflowBindingDto> bindings = new Dictionary<string, WorkflowBindingDto>(StringComparer.Ordinal);
            List<WorkflowPathDto> paths = new List<WorkflowPathDto>();
            foreach (JsonElement path in Items(root, "workflowPaths"))
            {
                string name = Text(path, "name");
                CheckEvidence(path, evidence);
                string[] ids = Strings(path, "flowIds");
                WorkflowBindingDto? previous = null;
                foreach (string id in ids)
                {
                    if (!inventory.TryGetValue(id, out var actual) || (previous != null && (previous.Target != actual.Binding.Source || previous.Sheet != actual.Binding.Sheet)))
                    {
                        throw new InvalidDataException($"Unknown or disconnected workflow step {id} in {name}.");
                    }

                    previous = actual.Binding;
                    bindings.TryAdd(id, previous);
                }

                List<WorkflowLinkDto> links = new List<WorkflowLinkDto>();
                foreach (JsonElement link in Items(path, "links", optional: true))
                {
                    CheckEvidence(link, evidence);
                    string kind = Text(link, "kind"), destination = Text(link, "path");
                    if ((kind != "continues-on" && kind != "related-view") || name == destination || links.Any(item => item.Path == destination))
                    {
                        throw new InvalidDataException($"Invalid workflow link in {name}.");
                    }

                    links.Add(new WorkflowLinkDto { Kind = kind, Path = destination });
                }

                paths.Add(new WorkflowPathDto { Name = name, FlowIds = ids, Links = links.Count > 0 ? links : null });
            }

            if (paths.Count == 0)
            {
                throw new InvalidDataException("The ledger declares no workflow paths to embed.");
            }

            ILookup<string, WorkflowPathDto> names = paths.ToLookup(path => path.Name, StringComparer.Ordinal);
            if (paths.SelectMany(path => path.Links ?? Array.Empty<WorkflowLinkDto>()).Any(link => names[link.Path].Count() != 1))
            {
                throw new InvalidDataException("A workflow link has an unknown or ambiguous destination.");
            }

            return NativeTm7Document.EmbedGuide(content, new WorkflowGuideDto { Version = 1, Paths = paths, Bindings = bindings });
        }

        private static string Alias(IReadOnlyDictionary<string, string> properties, string id)
            => properties.TryGetValue("Alias", out string? alias) && !string.IsNullOrEmpty(alias) ? alias : id;

        private static string Text(JsonElement record, string field)
        {
            if (record.ValueKind == JsonValueKind.Object && record.TryGetProperty(field, out JsonElement item) && item.ValueKind == JsonValueKind.String
                && item.GetString() is string text && !string.IsNullOrWhiteSpace(text))
            {
                return text;
            }

            throw new InvalidDataException($"Expected nonblank workflow ledger field: {field}.");
        }

        private static JsonElement[] Items(JsonElement record, string field, bool optional = false)
        {
            if (record.ValueKind == JsonValueKind.Object && record.TryGetProperty(field, out JsonElement item))
            {
                if (item.ValueKind == JsonValueKind.Array)
                {
                    return item.EnumerateArray().ToArray();
                }
            }
            else if (optional)
            {
                return Array.Empty<JsonElement>();
            }

            throw new InvalidDataException($"Expected a workflow ledger array: {field}.");
        }

        private static string[] Strings(JsonElement record, string field)
        {
            JsonElement[] items = Items(record, field);
            if (items.Length == 0 || items.Any(item => item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString())))
            {
                throw new InvalidDataException($"Expected nonempty workflow references: {field}.");
            }

            return items.Select(item => item.GetString() ?? string.Empty).ToArray();
        }

        private static void CheckEvidence(JsonElement record, Dictionary<string, string> evidence)
        {
            string[] refs = Strings(record, "evidenceIds");
            if (refs.Distinct(StringComparer.Ordinal).Count() != refs.Length || refs.Any(id => !evidence.ContainsKey(id)) || refs.All(id => evidence[id] == "assumption"))
            {
                throw new InvalidDataException("Missing or unsupported workflow evidence.");
            }
        }
    }
}
