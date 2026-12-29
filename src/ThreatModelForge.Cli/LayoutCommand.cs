namespace ThreatModelForge.Cli
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Linq;
    using System.Text.Json;
    using System.Text.Json.Nodes;
    using System.Text.Json.Serialization;
    using ThreatModelForge.Editing;
    using ThreatModelForge.Engine;
    using ThreatModelForge.Formats;
    using ThreatModelForge.Model;
    using ThreatModelForge.Model.Abstracts;

    /// <summary>
    /// Implements <c>tmforge layout</c>: applies a deterministic, dependency-free layered auto-layout
    /// to a model's pages, so an author never has to hand-place coordinates. Components are arranged
    /// left-to-right by their data flows inside the trust boundary they already belong to, boundaries
    /// are resized around their members, and flow labels are placed clear of the shapes and of each
    /// other. <c>--labels</c> restricts changes to automatic connector handles.
    /// </summary>
    internal static class LayoutCommand
    {
        /// <summary>
        /// Runs the layout command.
        /// </summary>
        /// <param name="args">The command arguments (after the verb).</param>
        /// <returns>Zero on success; a non-zero value on error.</returns>
        public static int Run(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                PrintUsage();
                return 1;
            }

            CliArgs parsed = CliArgs.Parse(args, new[] { "node-spacing", "layer-spacing", "page", "restarts", "seed" }, new[] { "labels", "check", "plan" });
            if (parsed.Help)
            {
                PrintUsage();
                return 0;
            }

            bool labelsOnly = parsed.HasFlag("labels");
            bool check = parsed.HasFlag("check");
            if (parsed.UnknownFlags.Count > 0)
            {
                Console.Error.WriteLine("Unknown option: " + parsed.UnknownFlags[0]);
                PrintUsage();
                return 1;
            }

            string? input = parsed.Positionals.Count > 0 ? parsed.Positionals[0] : null;
            if (string.IsNullOrEmpty(input))
            {
                PrintUsage();
                return 1;
            }

            if (parsed.HasFlag("plan"))
            {
                return Plan(parsed, input);
            }

            if (parsed.Get("restarts") != null || parsed.Get("seed") != null)
            {
                Console.Error.WriteLine("--restarts and --seed require --plan.");
                return 1;
            }

            if (!File.Exists(input))
            {
                Console.Error.WriteLine("File not found: " + input);
                return 1;
            }

            LayoutOptions options = new LayoutOptions();
            foreach (string name in new[] { "node-spacing", "layer-spacing" })
            {
                string? value = parsed.Get(name);
                if (value != null && (!TryGetInt(parsed, name, out int spacing) || spacing < 1 || spacing > 4096))
                {
                    Console.Error.WriteLine("--" + name + " must be an integer between 1 and 4096.");
                    return 1;
                }
            }

            if (TryGetInt(parsed, "node-spacing", out int nodeSpacing))
            {
                options.NodeSpacing = nodeSpacing;
            }

            if (TryGetInt(parsed, "layer-spacing", out int layerSpacing))
            {
                options.LayerSpacing = layerSpacing;
            }

            string? pageSpec = parsed.Get("page");
            if (!check && !labelsOnly && IsCanonicalJson(input!))
            {
                return ArrangeJson(input!, pageSpec, options, parsed.Json);
            }

            (ThreatModel model, IThreatModelFormat? format) = CliModelLoader.Load(input!);
            if (format == null || (!check && !format.Capabilities.CanWrite))
            {
                Console.Error.WriteLine("The model's format does not support writing.");
                return 1;
            }

            List<DrawingSurfaceModel> targets = new List<DrawingSurfaceModel>();
            if (string.IsNullOrEmpty(pageSpec))
            {
                targets.AddRange(model.DrawingSurfaceList);
            }
            else if (AuthoringSupport.TryResolveDiagram(model, pageSpec!, out DrawingSurfaceModel? resolved, out string? pageError))
            {
                targets.Add(resolved!);
            }
            else
            {
                Console.Error.WriteLine(pageError);
                return 1;
            }

            int labelled = 0;
            bool persistLabels = format is not TmForgeJsonFormat;
            if (!check && persistLabels && !LayoutOperations.TryApplyFile(input!, model, format, targets, options, labelsOnly, out labelled, out string? layoutError))
            {
                Console.Error.WriteLine(layoutError);
                return 1;
            }

            int components = targets.Sum(page => page.Borders.Values.OfType<DrawingElement>().Count(element => element is not BorderBoundary));
            List<LabelOverlap> overlaps = targets.SelectMany(page => DiagramLabels.Inspect(page, options)).ToList();
            if (check)
            {
                return Report(parsed, targets, components, overlaps);
            }

            if (parsed.Json)
            {
                CliJson.WriteEnvelope("layout", new
                {
                    pages = targets.Count,
                    components,
                    labelsMoved = labelled,
                    labelOverlaps = overlaps.Count,
                    labelsPersisted = persistLabels,
                });
            }
            else
            {
                Console.Error.WriteLine(!persistLabels
                    ? "Canonical JSON does not store engine label positions. Use Studio's Labels only action; no file was changed."
                    : (labelsOnly
                        ? "Placed " + labelled + " flow label(s)"
                        : "Laid out " + components + " component(s)") +
                        " across " + targets.Count + " page(s) in " + input + ".");
                WarnAboutOverlaps(overlaps);
            }

            return 0;
        }

        private static int Plan(CliArgs parsed, string input)
        {
            if (parsed.Positionals.Count != 1 || parsed.HasFlag("check") || parsed.HasFlag("labels")
                || parsed.Get("node-spacing") != null || parsed.Get("layer-spacing") != null || parsed.Get("page") != null
                || parsed.Defines.Count > 0 || parsed.Properties.Count > 0)
            {
                Console.Error.WriteLine("--plan accepts one topology input and only --restarts, --seed and --json.");
                return 1;
            }

            int restarts = 0;
            int seed = 0;
            if ((parsed.Get("restarts") != null && !TryGetInt(parsed, "restarts", out restarts))
                || (parsed.Get("seed") != null && !TryGetInt(parsed, "seed", out seed)))
            {
                Console.Error.WriteLine("--restarts and --seed must be integers.");
                return 1;
            }

            string json = input == "-" ? Console.In.ReadToEnd() : File.ReadAllText(input);
            PlanRequest request = JsonSerializer.Deserialize<PlanRequest>(json, new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
                RespectNullableAnnotations = true,
                AllowDuplicateProperties = false,
            }) ?? throw new JsonException("A layout plan request is required.");
            var (pages, baseline) = LayoutPlanner.Generate(request.Pages, restarts, seed);
            if (parsed.Json)
            {
                CliJson.WriteEnvelope("layout", new { pages, baseline });
            }
            else
            {
                foreach (LayoutPlanner.Placement page in pages)
                {
                    Console.Out.WriteLine($"Page '{page.Id}': {page.Boxes.Count} shapes, {page.Crossings} predicted crossings, {page.Length} total edge length.");
                    foreach (string warning in page.Warnings)
                    {
                        Console.Error.WriteLine("WARNING: " + warning);
                    }
                }
            }

            return 0;
        }

        private static bool IsCanonicalJson(string path)
        {
            IThreatModelFormat? format = ThreatModelFormatRegistry.CreateDefault().FindByExtension(path);
            if (format != null)
            {
                return format is TmForgeJsonFormat;
            }

            using FileStream stream = File.OpenRead(path);
            return new TmForgeJsonFormat().CanRead(stream);
        }

        private static int ArrangeJson(string path, string? page, LayoutOptions options, bool json)
        {
            // Canonical JSON is already the author's document. A format write would re-key aliases,
            // drop analysis settings and omit client view state. Patch only rectangles instead.
            JsonNode document = JsonNode.Parse(File.ReadAllText(path), new JsonNodeOptions { PropertyNameCaseInsensitive = true })
                ?? throw new JsonException("A model document is required.");
            LayoutResultDto result = EngineService.Layout(new LayoutRequestDto
            {
                Model = document.Deserialize<TmForgeModelDto>(new JsonSerializerOptions { PropertyNameCaseInsensitive = true }),
                Page = page,
                Options = options,
            });
            if (!result.Success)
            {
                Console.Error.WriteLine(result.Error);
                return 1;
            }

            Dictionary<string, LayoutElementDto> geometry = result.Elements.ToDictionary(element => element.Id, StringComparer.Ordinal);
            void Update(JsonNode? node)
            {
                if (node?["elements"] is not JsonArray elements)
                {
                    return;
                }

                foreach (JsonNode? element in elements)
                {
                    string? id = element?["id"]?.GetValue<string>();
                    if (id == null || !geometry.TryGetValue(id, out LayoutElementDto? placed))
                    {
                        continue;
                    }

                    element!["x"] = placed.X;
                    element["y"] = placed.Y;
                    element["width"] = placed.Width;
                    element["height"] = placed.Height;
                }
            }

            Update(document);
            if (document["diagrams"] is JsonArray diagrams)
            {
                foreach (JsonNode? diagram in diagrams)
                {
                    Update(diagram);
                }
            }

            AuthoringSupport.WriteAtomically(path, stream =>
            {
                using Utf8JsonWriter writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
                document.WriteTo(writer);
            });
            if (json)
            {
                CliJson.WriteEnvelope("layout", new { pages = result.Pages, components = result.Components, labelsMoved = 0, labelOverlaps = result.LabelOverlaps, labelsPersisted = false });
            }
            else
            {
                Console.Error.WriteLine($"Laid out {result.Components} component(s) across {result.Pages} page(s) in {path}. JSON retains its author-owned state; labels are rendered by the consuming host.");
            }

            return 0;
        }

        /// <summary>
        /// Reports the label collisions found by <c>--check</c> without writing the model, and fails
        /// when any remain so a publishing gate can depend on the diagram being legible.
        /// </summary>
        /// <param name="parsed">The parsed arguments.</param>
        /// <param name="targets">The pages inspected.</param>
        /// <param name="components">The number of components inspected.</param>
        /// <param name="overlaps">The collisions found.</param>
        /// <returns>Zero when the diagram is legible; one when it is not.</returns>
        private static int Report(CliArgs parsed, List<DrawingSurfaceModel> targets, int components, List<LabelOverlap> overlaps)
        {
            int pages = targets.Count;
            var obstructions = targets.SelectMany(page => LayoutOperations.InspectRoutes(page)
                .Select(item => new { diagramId = page.Guid, flowId = item.FlowId, shapeIds = item.ShapeIds })).ToArray();
            if (parsed.Json)
            {
                CliJson.WriteEnvelope("layout", new
                {
                    pages,
                    components,
                    labelOverlaps = overlaps.Count,
                    obstructedRoutes = obstructions.Length,
                    routeObstructions = obstructions,
                    overlaps = overlaps.Select(overlap => new
                    {
                        flow = overlap.Flow,
                        obstructedBy = overlap.ObstructedBy,
                        kind = overlap.Kind,
                        area = overlap.Area,
                    }).ToList(),
                });
            }
            else if (overlaps.Count == 0)
            {
                Console.Error.WriteLine("No obstructed flow labels across " + pages + " page(s).");
            }
            else
            {
                WarnAboutOverlaps(overlaps);
                foreach (LabelOverlap overlap in overlaps)
                {
                    Console.Error.WriteLine("  '" + overlap.Flow + "' is covered by the " + overlap.Kind + " '" + overlap.ObstructedBy + "'.");
                }
            }

            if (!parsed.Json && obstructions.Length > 0)
            {
                Console.Error.WriteLine($"{obstructions.Length} connector(s) pass through unrelated components. Inspect the routes with --check --json.");
            }

            return overlaps.Count == 0 ? 0 : 1;
        }

        /// <summary>
        /// Warns that labels remain obstructed. Layout can move a label but not shorten it: a flow
        /// name wider than the space between the elements it joins cannot be placed clear of them, so
        /// the remedy is a shorter name (with the sentence moved into a property) or fewer objects per
        /// page, and the caller is the only one who can choose.
        /// </summary>
        /// <param name="overlaps">The collisions found.</param>
        private static void WarnAboutOverlaps(List<LabelOverlap> overlaps)
        {
            if (overlaps.Count == 0)
            {
                return;
            }

            Console.Error.WriteLine(
                overlaps.Count + " flow label(s) are still covered. Flow names are drawn unwrapped, so a long " +
                "name needs more room than the flow it names; shorten the names or split the page.");
        }

        private static bool TryGetInt(CliArgs parsed, string name, out int value)
        {
            string? raw = parsed.Get(name);
            if (!string.IsNullOrEmpty(raw) && int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
            {
                return true;
            }

            value = 0;
            return false;
        }

        private static void PrintUsage()
        {
            Console.Error.WriteLine("Auto-lay-out a model's pages (layered, trust-boundary aware, with flow labels placed).");
            Console.Error.WriteLine("Usage:");
            Console.Error.WriteLine("  tmforge layout [--page <name|index>] [--node-spacing <n>] [--layer-spacing <n>] [--labels] [--check] [--json] <model>");
            Console.Error.WriteLine("  tmforge layout --plan <topology.json|-> [--restarts <0..64>] [--seed <n>] [--json]");
            Console.Error.WriteLine();
            Console.Error.WriteLine("Arranges components by their data flows so you need not hand-place coordinates.");
            Console.Error.WriteLine("Components keep the trust boundary they were in; boundaries are resized around them.");
            Console.Error.WriteLine("Refuses layout without writing if any page's boundary memberships or flow crossings would change.");
            Console.Error.WriteLine("  --labels  Route automatic curves and place labels without rearranging shapes.");
            Console.Error.WriteLine("  --check   Inspect labels and native routes without writing. Obstructed labels exit 1; route obstructions are advisory.");
            Console.Error.WriteLine("  --plan    Plan initial geometry from explicit page topology without writing. Use - for stdin and --json for rectangles.");
        }

        private sealed class PlanRequest
        {
            public IReadOnlyList<LayoutPlanner.Page> Pages { get; init; } = Array.Empty<LayoutPlanner.Page>();
        }
    }
}
