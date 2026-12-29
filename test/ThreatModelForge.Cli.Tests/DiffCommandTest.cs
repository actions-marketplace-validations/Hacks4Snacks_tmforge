namespace ThreatModelForge.Cli.Tests
{
    using System;
    using System.IO;
    using System.Text.Json;
    using Microsoft.VisualStudio.TestTools.UnitTesting;
    using ThreatModelForge.Editing;
    using ThreatModelForge.Model;

    /// <summary>
    /// Unit tests for the <see cref="DiffCommand"/> class.
    /// </summary>
    [TestClass]
    public class DiffCommandTest
    {
        /// <summary>
        /// Gets or sets the working directory created for each test.
        /// </summary>
        private string WorkingDirectory { get; set; } = string.Empty;

        /// <summary>
        /// Creates an isolated working directory for the test.
        /// </summary>
        [TestInitialize]
        public void Initialize()
        {
            this.WorkingDirectory = Path.Join(Path.GetTempPath(), "tmforge-diff-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(this.WorkingDirectory);
        }

        /// <summary>
        /// Removes the working directory after the test.
        /// </summary>
        [TestCleanup]
        public void Cleanup()
        {
            if (Directory.Exists(this.WorkingDirectory))
            {
                Directory.Delete(this.WorkingDirectory, recursive: true);
            }
        }

        /// <summary>
        /// Verifies that two byte-identical models report no differences.
        /// </summary>
        [TestMethod]
        public void IdenticalModelsReportNoDifferences()
        {
            string basePath = this.Write("base.tm7", BuildBase(out _));
            string revisedPath = Path.Join(this.WorkingDirectory, "revised.tm7");
            File.Copy(basePath, revisedPath);

            (int exit, string output) = Capture(new[] { basePath, revisedPath });

            Assert.AreEqual(0, exit);
            StringAssert.Contains(output, "No differences.");
        }

        /// <summary>
        /// Verifies that renaming an element is reported under the "Modified" section.
        /// </summary>
        [TestMethod]
        public void RenameIsReportedAsModified()
        {
            string basePath = this.Write("base.tm7", BuildBase(out Guid process));

            ThreatModel revised = Load(basePath);
            new DiagramEditor(revised).SetElementName(revised.DrawingSurfaceList[0], process, "Renamed");
            string revisedPath = this.Write("revised.tm7", revised);

            (int exit, string output) = Capture(new[] { basePath, revisedPath });

            Assert.AreEqual(0, exit);
            StringAssert.Contains(output, "Modified:");
            StringAssert.Contains(output, "Renamed");
        }

        /// <summary>
        /// Verifies that adding an element is counted in the JSON envelope summary.
        /// </summary>
        [TestMethod]
        public void AddedElementJsonReportsSummary()
        {
            string basePath = this.Write("base.tm7", BuildBase(out _));

            ThreatModel revised = Load(basePath);
            new DiagramEditor(revised).AddElement(revised.DrawingSurfaceList[0], StencilKind.Process, 10, 10);
            string revisedPath = this.Write("revised.tm7", revised);

            (int exit, string output) = Capture(new[] { basePath, revisedPath, "--json" });

            Assert.AreEqual(0, exit);
            using JsonDocument document = JsonDocument.Parse(output);
            JsonElement summary = document.RootElement.GetProperty("data").GetProperty("summary");
            Assert.AreEqual(1, summary.GetProperty("added").GetInt32());
            Assert.AreEqual(0, summary.GetProperty("removed").GetInt32());
        }

        /// <summary>
        /// Verifies that a missing input file is reported as an error.
        /// </summary>
        [TestMethod]
        public void MissingFileReturnsError()
        {
            string basePath = this.Write("base.tm7", BuildBase(out _));

            (int exit, _) = Capture(new[] { basePath, Path.Join(this.WorkingDirectory, "does-not-exist.tm7") });

            Assert.AreEqual(1, exit);
        }

        /// <summary>
        /// Verifies that the textconv rendering is deterministic and shows the model's structure.
        /// </summary>
        [TestMethod]
        public void TextconvIsDeterministicAndReadable()
        {
            string path = this.Write("model.tm7", BuildBase(out _));

            (int firstExit, string first) = Capture(new[] { "--textconv", path });
            (int secondExit, string second) = Capture(new[] { "--textconv", path });

            Assert.AreEqual(0, firstExit);
            Assert.AreEqual(0, secondExit);
            Assert.AreEqual(first, second);
            StringAssert.Contains(first, "diagram \"Main\"");
            StringAssert.Contains(first, "process \"Web App\"");
        }

        /// <summary>
        /// Verifies that re-serializing a model does not change its textconv rendering, so a mere
        /// round-trip produces an empty git diff.
        /// </summary>
        [TestMethod]
        public void TextconvIsStableAcrossReserialization()
        {
            string originalPath = this.Write("original.tm7", BuildBase(out _));
            string reserializedPath = this.Write("reserialized.tm7", Load(originalPath));

            (int firstExit, string original) = Capture(new[] { "--textconv", originalPath });
            (int secondExit, string reserialized) = Capture(new[] { "--textconv", reserializedPath });

            Assert.AreEqual(0, firstExit);
            Assert.AreEqual(0, secondExit);
            Assert.AreEqual(original, reserialized);
        }

        /// <summary>
        /// Verifies that moving a flow out of a trust boundary is reported, even though it changes no
        /// stored property and so produces no structural difference at all. Without this the command
        /// would print "No differences." for a change of exposure.
        /// </summary>
        [TestMethod]
        public void MovingAFlowOutOfABoundaryIsReportedDespiteNoStructuralChange()
        {
            string basePath = this.Write("base.tm7", BuildWithBoundary(crossing: true));
            string revisedPath = this.Write("revised.tm7", BuildWithBoundary(crossing: false));

            (int exit, string output) = Capture(new[] { basePath, revisedPath });

            Assert.AreEqual(0, exit);
            StringAssert.Contains(output, "Boundary crossings:");
            StringAssert.Contains(output, "no longer crosses \"Perimeter\"");
            Assert.IsFalse(output.Contains("No differences."), output);
        }

        /// <summary>
        /// Verifies that the JSON envelope carries the crossing changes and counts them in the summary.
        /// </summary>
        [TestMethod]
        public void CrossingChangesAppearInTheJsonEnvelope()
        {
            string basePath = this.Write("base.tm7", BuildWithBoundary(crossing: false));
            string revisedPath = this.Write("revised.tm7", BuildWithBoundary(crossing: true));

            (int exit, string output) = Capture(new[] { basePath, revisedPath, "--json" });

            Assert.AreEqual(0, exit);
            using JsonDocument document = JsonDocument.Parse(output);
            JsonElement data = document.RootElement.GetProperty("data");
            Assert.AreEqual(1, data.GetProperty("summary").GetProperty("crossingChanges").GetInt32());

            JsonElement crossing = data.GetProperty("crossings").EnumerateArray().Single();
            Assert.AreEqual("modified", crossing.GetProperty("kind").GetString());
            Assert.AreEqual(
                "Perimeter",
                crossing.GetProperty("added").EnumerateArray().Single().GetProperty("name").GetString());
        }

        /// <summary>Decision-only changes are visible in both review formats, with Markdown-safe multi-line evidence.</summary>
        [TestMethod]
        public void ReviewIncludesDecisionEvidenceAndRetainsAuthorIds()
        {
            const string original = """
                {"schema":"tmforge-json","version":"0.1","elements":[{"id":"service","kind":"process","name":"Orders","x":0,"y":0}],"flows":[],
                 "threats":[{"id":"manual:orders","manual":true,"category":"Repudiation","state":"Accepted","title":"Audit","justification":"Prior","elementIds":["service"]}]}
                """;
            string baseline = Path.Join(this.WorkingDirectory, "base.tmforge.json");
            string proposed = Path.Join(this.WorkingDirectory, "proposed.tmforge.json");
            File.WriteAllText(baseline, original);
            File.WriteAllText(proposed, original.Replace("Prior", "New|reason\\n<evidence>"));

            (int exit, string markdown) = Capture(new[] { "--review", baseline, proposed });
            Assert.AreEqual(0, exit);
            StringAssert.Contains(markdown, "### Decisions (1)");
            StringAssert.Contains(markdown, "| justification | Prior | New&#124;reason<br />&#60;evidence&#62; |");
            (int jsonExit, string output) = Capture(new[] { "--review", baseline, proposed, "--json" });
            Assert.AreEqual(0, jsonExit);
            using JsonDocument document = JsonDocument.Parse(output);
            JsonElement result = document.RootElement.GetProperty("data");
            Assert.IsTrue(result.GetProperty("decisionsAvailable").GetBoolean());
            JsonElement change = result.GetProperty("changes").EnumerateArray().Single();
            Assert.AreEqual("manual:orders", change.GetProperty("threatId").GetString());
            Assert.AreEqual("service", change.GetProperty("baselineElementIds")[0].GetString());
            Assert.AreEqual("New|reason\n<evidence>", change.GetProperty("properties")[0].GetProperty("to").GetString());
        }

        private static (int Exit, string Output) Capture(string[] args)
        {
            using StringWriter writer = new StringWriter();
            TextWriter original = Console.Out;
            Console.SetOut(writer);
            try
            {
                int exit = DiffCommand.Run(args);
                return (exit, writer.ToString());
            }
            finally
            {
                Console.SetOut(original);
            }
        }

        private static ThreatModel Load(string path)
        {
            using FileStream stream = File.OpenRead(path);
            return ThreatModel.Load(stream);
        }

        private static ThreatModel BuildBase(out Guid process)
        {
            process = Guid.NewGuid();
            Guid store = Guid.NewGuid();
            Guid flow = Guid.NewGuid();

            StencilRectangle processElement = new StencilRectangle { Guid = process, TypeId = "GE.P", Left = 0, Top = 0, Width = 60, Height = 40 };
            DiagramElementHelper.SetName(processElement, "Web App");

            StencilEllipse storeElement = new StencilEllipse { Guid = store, TypeId = "GE.DS", Left = 200, Top = 0, Width = 60, Height = 40 };
            DiagramElementHelper.SetName(storeElement, "Database");

            Connector flowElement = new Connector { Guid = flow, TypeId = "GE.DF", SourceGuid = process, TargetGuid = store, SourceX = 60, SourceY = 20, TargetX = 200, TargetY = 20 };
            DiagramElementHelper.SetName(flowElement, "query");

            DrawingSurfaceModel surface = new DrawingSurfaceModel { Guid = Guid.NewGuid(), Header = "Main" };
            surface.Borders[process] = processElement;
            surface.Borders[store] = storeElement;
            surface.Lines[flow] = flowElement;

            ThreatModel model = new ThreatModel();
            model.DrawingSurfaceList.Add(surface);
            return model;
        }

        /// <summary>
        /// Builds a model with a trust boundary and one flow, where only the flow's source coordinate
        /// differs between the two variants. Every stored property is identical either way, so the two
        /// models differ solely in what the flow crosses.
        /// </summary>
        /// <param name="crossing">Whether the flow should start inside the boundary and so cross it.</param>
        /// <returns>The model.</returns>
        private static ThreatModel BuildWithBoundary(bool crossing)
        {
            Guid boundary = new Guid("44444444-4444-4444-4444-444444444444");
            Guid flow = new Guid("55555555-5555-5555-5555-555555555555");

            BorderBoundary boundaryElement = new BorderBoundary
            {
                Guid = boundary,
                GenericTypeId = "GE.TB.B",
                TypeId = "GE.TB.B",
                Left = 50,
                Top = 50,
                Width = 200,
                Height = 200,
            };
            DiagramElementHelper.SetName(boundaryElement, "Perimeter");

            Connector flowElement = new Connector
            {
                Guid = flow,
                TypeId = "GE.DF",
                SourceX = crossing ? 60 : 10,
                SourceY = crossing ? 60 : 10,
                TargetX = 500,
                TargetY = 500,
            };
            DiagramElementHelper.SetName(flowElement, "query");

            DrawingSurfaceModel surface = new DrawingSurfaceModel
            {
                Guid = new Guid("66666666-6666-6666-6666-666666666666"),
                Header = "Main",
            };
            surface.Borders[boundary] = boundaryElement;
            surface.Lines[flow] = flowElement;

            ThreatModel model = new ThreatModel();
            model.DrawingSurfaceList.Add(surface);
            return model;
        }

        private string Write(string name, ThreatModel model)
        {
            string path = Path.Join(this.WorkingDirectory, name);
            File.WriteAllBytes(path, new DiagramEditor(model).ToBytes());
            return path;
        }
    }
}
