namespace ThreatModelForge.Cli.Tests
{
    using System;
    using System.IO;
    using System.Linq;
    using System.Text.Json;
    using Microsoft.VisualStudio.TestTools.UnitTesting;
    using ThreatModelForge.Analysis;
    using ThreatModelForge.Editing;
    using ThreatModelForge.Engine;
    using ThreatModelForge.Model;
    using ThreatModelForge.Model.Abstracts;

    /// <summary>
    /// Unit tests for logical boundary membership (<c>add --boundary</c>) and the auto-layout verb
    /// (<c>tmforge layout</c>).
    /// </summary>
    [TestClass]
    public class BoundaryAndLayoutTest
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
            this.WorkingDirectory = Path.Join(Path.GetTempPath(), "tmforge-boundary-" + Guid.NewGuid().ToString("N"));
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
        /// <c>add --boundary</c> records membership and positions the element inside the boundary.
        /// </summary>
        [TestMethod]
        public void AddBoundaryRecordsMembershipAndPlacesInside()
        {
            string path = this.NewModel();
            Capture(() => AddCommand.Run(new[] { "boundary", path, "--alias", "TB", "--name", "Edge" }));

            (int exit, _) = Capture(() => AddCommand.Run(new[] { "process", path, "--alias", "P1", "--name", "Proc", "--boundary", "TB" }));
            Assert.AreEqual(0, exit);

            (int showExit, string showOut) = Capture(() => ShowCommand.Run(new[] { path, "--id", "P1", "--json" }));
            Assert.AreEqual(0, showExit);
            using JsonDocument document = JsonDocument.Parse(showOut);
            Assert.AreEqual("TB", document.RootElement.GetProperty("data").GetProperty("properties").GetProperty("Boundary").GetString());

            (DrawingElement boundary, DrawingElement process) = LoadPair(path, "Edge", "Proc");
            Assert.IsTrue(process.Left >= boundary.Left && process.Left < boundary.Left + boundary.Width, "the element must be within the boundary horizontally");
            Assert.IsTrue(process.Top >= boundary.Top && process.Top < boundary.Top + boundary.Height, "the element must be within the boundary vertically");
        }

        /// <summary>
        /// <c>add --boundary</c> with an unknown boundary reference is rejected.
        /// </summary>
        [TestMethod]
        public void AddBoundaryUnknownReferenceFails()
        {
            string path = this.NewModel();

            (int exit, _) = Capture(() => AddCommand.Run(new[] { "process", path, "--name", "Proc", "--boundary", "does-not-exist" }));

            Assert.AreEqual(1, exit);
        }

        /// <summary>
        /// <c>tmforge layout</c> arranges the components and reports how many it placed.
        /// </summary>
        [TestMethod]
        public void LayoutArrangesComponents()
        {
            string path = this.NewModel();
            string a = AddElement("process", path, "A");
            string b = AddElement("process", path, "B");
            Capture(() => ConnectCommand.Run(new[] { path, "--source", a, "--target", b }));

            (int exit, string stdout) = Capture(() => LayoutCommand.Run(new[] { path, "--json" }));

            Assert.AreEqual(0, exit);
            using JsonDocument document = JsonDocument.Parse(stdout);
            Assert.AreEqual(2, document.RootElement.GetProperty("data").GetProperty("components").GetInt32());

            (DrawingElement first, DrawingElement second) = LoadPair(path, "A", "B");
            Assert.AreNotEqual(first.Left, second.Left, "connected components should land in different layers (columns)");
        }

        /// <summary>
        /// <c>tmforge layout --labels</c> places the flow labels without rearranging hand-placed
        /// shapes, which is what a model whose geometry comes from a manifest needs. The whole surface
        /// may still be translated to stay inside the tool's coordinate range, so what must hold is
        /// that the shapes keep their positions relative to one another.
        /// </summary>
        [TestMethod]
        public void LayoutLabelsLeavesShapesInPlace()
        {
            string path = this.NewModel();
            string a = AddElement("process", path, "A");
            string b = AddElement("process", path, "B");
            Capture(() => ConnectCommand.Run(new[] { path, "--source", a, "--target", b, "--name", "Credential material handed to the signer" }));
            Capture(() => ConnectCommand.Run(new[] { path, "--source", b, "--target", a, "--name", "Signed material returned to the caller" }));
            (DrawingElement beforeFirst, DrawingElement beforeSecond) = LoadPair(path, "A", "B");
            (int offsetX, int offsetY) = (beforeSecond.Left - beforeFirst.Left, beforeSecond.Top - beforeFirst.Top);

            (int exit, string stdout) = Capture(() => LayoutCommand.Run(new[] { path, "--labels", "--json" }));

            Assert.AreEqual(0, exit);
            using JsonDocument document = JsonDocument.Parse(stdout);
            Assert.AreEqual(0, document.RootElement.GetProperty("data").GetProperty("labelOverlaps").GetInt32());

            (DrawingElement afterFirst, DrawingElement afterSecond) = LoadPair(path, "A", "B");
            Assert.AreEqual(offsetX, afterSecond.Left - afterFirst.Left, "shapes must keep their relative arrangement");
            Assert.AreEqual(offsetY, afterSecond.Top - afterFirst.Top, "shapes must keep their relative arrangement");
        }

        /// <summary>A label can already be clear while its arrow passes through an unrelated store.</summary>
        [TestMethod]
        public void ApplyAndLabelsRouteOpposingFlowsAroundStore()
        {
            const string Manifest = """
                {"elements":[
                  {"alias":"a","kind":"process","name":"A","x":100,"y":300,"width":100,"height":60},
                  {"alias":"b","kind":"process","name":"B","x":800,"y":300,"width":100,"height":60},
                  {"alias":"c","kind":"store","name":"Store","x":320,"y":280,"width":80,"height":100}],
                 "flows":[{"alias":"send","from":"a","to":"b","name":"Send"},{"alias":"reply","from":"b","to":"a","name":"Reply"}]}
                """;
            string manifest = Path.Join(this.WorkingDirectory, "input.tm.json");
            string generated = Path.Join(this.WorkingDirectory, "generated.tm7");
            File.WriteAllText(manifest, Manifest);
            Assert.AreEqual(0, Capture(() => ApplyCommand.Run(new[] { manifest, "--out", generated })).Exit);
            (ThreatModel model, _) = CliModelLoader.Load(generated);
            DrawingSurfaceModel page = model.DrawingSurfaceList.Single();
            Connector[] flows = page.Lines.Values.OfType<Connector>().ToArray();
            string expected = Geometry(model);
            Assert.AreEqual(2, flows.Length);
            Assert.AreEqual(0, DiagramLabels.Inspect(page).Count);
            Assert.IsTrue(Math.Abs(DiagramLabels.LabelCenter(flows[0]).Y - DiagramLabels.LabelCenter(flows[1]).Y) >= 12);
            foreach (Connector flow in flows)
            {
                Assert.AreEqual((200, 800, 330, 330), (Math.Min(flow.SourceX, flow.TargetX), Math.Max(flow.SourceX, flow.TargetX), flow.SourceY, flow.TargetY));
                for (int step = 1; step < 100; step++)
                {
                    double t = step / 100.0;
                    double x = ((1 - t) * (1 - t) * flow.SourceX) + (2 * (1 - t) * t * flow.HandleX) + (t * t * flow.TargetX);
                    double y = 330 + (2 * (1 - t) * t * (flow.HandleY - 330));
                    Assert.IsFalse(x > 320 && x < 400 && y > 280 && y < 380, "The saved curve must clear the store, not just its midpoint.");
                }

                flow.BendOffset = null;
            }

            // Reproduce an older, labels-only model and embed its existing navigation.
            DiagramLabels.Deconflict(page);
            string path = this.SaveFixture(model);
            byte[] guided = WorkflowGuideImport.Embed(File.ReadAllBytes(path), """
                {"schemaVersion":1,"elements":[{"id":"a"},{"id":"b"},{"id":"c"}],"evidence":[{"id":"E1","type":"source"}],
                 "flows":[{"id":"send","sourceId":"a","targetId":"b","name":"Send"},{"id":"reply","sourceId":"b","targetId":"a","name":"Reply"}],
                 "workflowPaths":[{"name":"Deliver","flowIds":["send","reply"],"evidenceIds":["E1"]}]}
                """u8.ToArray());
            File.WriteAllBytes(path, guided);
            (int exit, string output) = Capture(() => LayoutCommand.Run(new[] { path, "--check", "--json" }));
            Assert.AreEqual(0, exit, "Route warnings alone must not fail the label gate.");
            using JsonDocument report = JsonDocument.Parse(output);
            JsonElement data = report.RootElement.GetProperty("data");
            Assert.AreEqual(2, data.GetProperty("obstructedRoutes").GetInt32());
            foreach (JsonElement obstruction in data.GetProperty("routeObstructions").EnumerateArray())
            {
                Assert.AreEqual(page.Guid, obstruction.GetProperty("diagramId").GetGuid());
                Assert.IsTrue(page.Lines.ContainsKey(obstruction.GetProperty("flowId").GetGuid()));
                Assert.AreEqual(FindByName(page, "Store").Guid, obstruction.GetProperty("shapeIds").EnumerateArray().Single().GetGuid());
            }

            CollectionAssert.AreEqual(guided, File.ReadAllBytes(path));
            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--labels" })).Exit);
            (ThreatModel routed, _) = CliModelLoader.Load(path);
            Assert.AreEqual(expected, Geometry(routed));
            Assert.IsTrue(ModelDiff.Compare(model, routed).IsEmpty);
            byte[] saved = File.ReadAllBytes(path);
            Assert.AreEqual("Deliver", EngineService.ReadModel(saved, "tm7").WorkflowGuide?.Paths.Single().Name);
            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--labels" })).Exit);
            CollectionAssert.AreEqual(saved, File.ReadAllBytes(path));
        }

        /// <summary>A boxed-in arrow must not detour outside the zone or across a trust line to look clear.</summary>
        /// <param name="lineBoundary">Use horizontal trust lines instead of a rectangular region.</param>
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void RoutingKeepsBlockedArrowWhenNoSafeDetourExists(bool lineBoundary)
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            DrawingSurfaceModel page = model.DrawingSurfaceList.Single();
            Connector flow = page.Lines.Values.OfType<Connector>().Single();
            DiagramEditor editor = new DiagramEditor(model);
            int y = flow.SourceY;
            Guid store = editor.AddElement(page, StencilKind.DataStore, flow.SourceX + 30, y - 60);
            editor.ResizeElement(page, store, flow.SourceX + 30, y - 60, 50, 120);
            if (lineBoundary)
            {
                foreach (int height in new[] { y - 40, y + 40 })
                {
                    LineBoundary boundary = new LineBoundary { Guid = Guid.NewGuid(), SourceX = 10, TargetX = 1990, SourceY = height, TargetY = height };
                    page.Lines.Add(boundary.Guid, boundary);
                }
            }
            else
            {
                AddFixtureBoundary(page, 100, y - 40, 1000, 80, "Zone");
            }

            string before = Geometry(model);
            Assert.AreEqual(0, LayoutOperations.RouteConnectors(page));
            Assert.AreEqual(before, Geometry(model));
            Assert.AreEqual(store, LayoutOperations.InspectRoutes(page).Single().ShapeIds.Single());
        }

        /// <summary>An intended boundary crossing is not permission to exit, re-enter and exit again.</summary>
        [TestMethod]
        public void RoutingRejectsExtraVisitsToAnAlreadyCrossedZone()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            DrawingSurfaceModel page = model.DrawingSurfaceList.Single();
            Connector flow = page.Lines.Values.OfType<Connector>().Single();
            DiagramEditor editor = new DiagramEditor(model);
            editor.ResizeElement(page, flow.SourceGuid, 1730, 140, 100, 60);
            editor.ResizeElement(page, flow.TargetGuid, 1730, 800, 100, 60);
            DiagramGeometry.RerouteConnectors(page);
            Guid store = editor.AddElement(page, StencilKind.DataStore, 100, 370);
            editor.ResizeElement(page, store, 100, 370, 1770, 70);
            Assert.AreEqual(1, LayoutOperations.RouteConnectors(page));
            Assert.IsEmpty(LayoutOperations.InspectRoutes(page));

            flow.BendOffset = null;
            AddFixtureBoundary(page, 100, 80, 1770, 670, "Zone");
            Assert.AreEqual(0, LayoutOperations.RouteConnectors(page));
            Assert.IsTrue(flow.HandleIsAtMidpoint, "A detour around the store would visit the zone twice.");
        }

        /// <summary>The shorter of two detours would write through a boundary caption.</summary>
        [TestMethod]
        public void RoutingClearsTitleAndPreservesAuthoredNativeBend()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            DrawingSurfaceModel page = model.DrawingSurfaceList.Single();
            Connector flow = page.Lines.Values.OfType<Connector>().Single();
            DiagramEditor editor = new DiagramEditor(model);
            int y = flow.SourceY;
            Guid store = editor.AddElement(page, StencilKind.DataStore, flow.SourceX + 30, y - 30);
            editor.ResizeElement(page, store, flow.SourceX + 30, y - 30, 50, 90);
            AddFixtureBoundary(page, 100, y - 52, 1000, 440, new string('Z', 100));
            flow.HandleY = y + 7;
            Assert.AreEqual(0, LayoutOperations.RouteConnectors(page));
            Assert.AreEqual(y + 7, flow.HandleY, "An unrecognized stored bend is not an automatic placement.");

            flow.BendOffset = null;
            Assert.AreEqual(1, LayoutOperations.RouteConnectors(page));
            Assert.IsTrue(flow.HandleY > y, "The upper corridor is occupied by the zone title.");
            Assert.IsEmpty(LayoutOperations.InspectRoutes(page));
            Assert.IsEmpty(DiagramLabels.Inspect(page));
        }

        /// <summary>Explicit straight bends and Studio waypoint paths must not be treated as unplaced on reopening.</summary>
        [TestMethod]
        public void LayoutLabelsRespectsAuthoredStudioRoutes()
        {
            TmForgeModelDto input = new TmForgeModelDto
            {
                Elements = new[]
                {
                    new TmForgeElementDto { Id = "a", Name = "A", Kind = "process", X = 100, Y = 300, Width = 100, Height = 60 },
                    new TmForgeElementDto { Id = "b", Name = "B", Kind = "process", X = 800, Y = 300, Width = 100, Height = 60 },
                    new TmForgeElementDto { Id = "c", Name = "C", Kind = "process", X = 320, Y = 280, Width = 80, Height = 100 },
                },
                Flows = new[]
                {
                    new TmForgeFlowDto { Id = "straight", Source = "a", Target = "b", Name = "Send", BendOffset = new TmForgePointDto() },
                    new TmForgeFlowDto { Id = "corners", Source = "b", Target = "a", Name = "Reply", Waypoints = new[] { new TmForgePointDto { X = 380, Y = 170 } } },
                    new TmForgeFlowDto { Id = "automatic", Source = "a", Target = "b", Name = "Cancel" },
                },
            };
            string path = Path.Join(this.WorkingDirectory, "studio.tm7");
            byte[] before = EngineService.ExportTm7(input);
            File.WriteAllBytes(path, before);
            (ThreatModel exported, _) = CliModelLoader.Load(path);
            DrawingSurfaceModel page = exported.DrawingSurfaceList.Single();
            CollectionAssert.AreEquivalent(
                new[] { AuthoringSupport.DeterministicId("straight"), AuthoringSupport.DeterministicId("corners") },
                LayoutOperations.InspectRoutes(page).Select(item => item.FlowId).ToArray());
            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--labels" })).Exit);
            CollectionAssert.AreEqual(before, File.ReadAllBytes(path));

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path })).Exit);
            TmForgeModelDto arranged = EngineService.ReadModel(File.ReadAllBytes(path), "tm7");
            Assert.IsNotNull(arranged.Flows!.Single(flow => flow.Id == "straight").BendOffset);
            Assert.AreEqual(380, arranged.Flows!.Single(flow => flow.Id == "corners").Waypoints!.Single().X);
            Assert.AreNotEqual(800, arranged.Elements!.Single(element => element.Id == "b").X);
        }

        /// <summary>
        /// <c>tmforge layout --check</c> fails and writes nothing when a label cannot be placed clear.
        /// Placement can move a name but not shorten it, so a name with nowhere to go stays covered,
        /// and a publishing gate has to be able to see that.
        /// </summary>
        [TestMethod]
        public void LayoutCheckReportsObstructedLabelsWithoutWriting()
        {
            // A long name between two shapes, with a third covering every direction it could move to.
            const string Boxed =
                "{\"name\":\"Boxed\",\"elements\":[" +
                "{\"alias\":\"a\",\"kind\":\"process\",\"name\":\"A\",\"x\":100,\"y\":200,\"width\":100,\"height\":60}," +
                "{\"alias\":\"b\",\"kind\":\"process\",\"name\":\"B\",\"x\":700,\"y\":200,\"width\":100,\"height\":60}," +
                "{\"alias\":\"c\",\"kind\":\"store\",\"name\":\"Covering store\",\"x\":210,\"y\":100,\"width\":480,\"height\":300}]," +
                "\"flows\":[{\"from\":\"a\",\"to\":\"b\",\"name\":\"A long flow name with nowhere to go\"}]}";
            string manifest = Path.Join(this.WorkingDirectory, "boxed.tm.json");
            string path = Path.Join(this.WorkingDirectory, "boxed.tm7");
            File.WriteAllText(manifest, Boxed);
            Assert.AreEqual(0, Capture(() => ApplyCommand.Run(new[] { manifest, "--out", path })).Exit);
            string before = File.ReadAllText(path);

            (int exit, string stdout) = Capture(() => LayoutCommand.Run(new[] { path, "--check", "--json" }));

            Assert.AreEqual(1, exit, "an obstructed diagram must fail the check");
            using JsonDocument document = JsonDocument.Parse(stdout);
            Assert.IsTrue(document.RootElement.GetProperty("data").GetProperty("labelOverlaps").GetInt32() > 0);
            Assert.AreEqual(before, File.ReadAllText(path), "--check must not write the model");
        }

        /// <summary>
        /// <c>tmforge layout --check</c> passes on a model the authoring verbs produced. Every write
        /// path to the tool's format places the labels, so an authored model is legible on arrival
        /// rather than only after someone remembers to run a layout pass.
        /// </summary>
        [TestMethod]
        public void LayoutCheckPassesForAnAuthoredModel()
        {
            string path = this.NewModel();
            string a = AddElement("process", path, "A");
            string b = AddElement("process", path, "B");
            Capture(() => ConnectCommand.Run(new[] { path, "--source", a, "--target", b, "--name", "Credential material handed to the signer" }));
            Capture(() => ConnectCommand.Run(new[] { path, "--source", b, "--target", a, "--name", "Signed material returned to the caller" }));

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--check" })).Exit);
        }

        /// <summary>A layout must not discard one of an element's overlapping trust claims.</summary>
        [TestMethod]
        public void LayoutRefusesOverlappingMembershipWithoutWriting()
        {
            ThreatModel model = LayoutFixture(overlapping: true);
            string path = this.SaveFixture(model);
            string before = File.ReadAllText(path);
            Assert.AreEqual(2, BoundaryCrossingDiff.Capture(model).Single().Boundaries.Count);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path, "--json" })).Exit);

            Assert.AreEqual(before, File.ReadAllText(path), "a refused layout must not write anything");
        }

        /// <summary>Connector coordinates, rather than node centers, determine the actual crossings.</summary>
        [TestMethod]
        public void LayoutRefusesConnectorCrossingChangesWithoutWriting()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            Connector flow = model.DrawingSurfaceList[0].Lines.Values.OfType<Connector>().Single();
            flow.SourceX = 50;
            Assert.AreEqual(0, BoundaryCrossingDiff.Capture(model).Single().Boundaries.Count);
            string path = this.SaveFixture(model);
            string before = File.ReadAllText(path);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            Assert.AreEqual(before, File.ReadAllText(path));
        }

        /// <summary>Nested boundary memberships and crossings survive successful arrangement and save.</summary>
        [TestMethod]
        public void LayoutPreservesNestedBoundaryCrossings()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            DrawingSurfaceModel surface = model.DrawingSurfaceList[0];
            AddFixtureBoundary(surface, 100, 100, 600, 600, "Outer");
            string path = this.SaveFixture(model);
            Assert.AreEqual(2, BoundaryCrossingDiff.Capture(model).Single().Boundaries.Count);

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            (ThreatModel after, _) = CliModelLoader.Load(path);
            Assert.IsTrue(BoundaryCrossingDiff.Compare(model, after).IsEmpty);
            Assert.IsTrue(ModelDiff.Compare(model, after).IsEmpty, "layout must not change identities, topology or properties");
        }

        /// <summary>An unsafe later page must prevent an earlier page from being saved too.</summary>
        [TestMethod]
        public void LayoutRefusesAllPagesAtomically()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            model.DrawingSurfaceList.Add(LayoutFixture(overlapping: true).DrawingSurfaceList[0]);
            string path = this.SaveFixture(model);
            string before = File.ReadAllText(path);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            Assert.AreEqual(before, File.ReadAllText(path));
        }

        /// <summary>Label-only cleanup remains usable when full layout would change trust claims.</summary>
        [TestMethod]
        public void LayoutLabelsPreservesOverlappingBoundaryCrossings()
        {
            ThreatModel model = LayoutFixture(overlapping: true);
            string path = this.SaveFixture(model);

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--labels" })).Exit);

            (ThreatModel after, _) = CliModelLoader.Load(path);
            Assert.IsTrue(BoundaryCrossingDiff.Compare(model, after).IsEmpty);
        }

        /// <summary>Line trust boundaries use intersection semantics and must also be preserved.</summary>
        [TestMethod]
        public void LayoutRefusesChangedLineBoundaryIntersections()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            DrawingSurfaceModel surface = model.DrawingSurfaceList[0];
            LineBoundary boundary = new LineBoundary
            {
                Guid = Guid.NewGuid(), SourceX = 600, SourceY = 100, TargetX = 600, TargetY = 900,
            };
            surface.Lines.Add(boundary.Guid, boundary);
            Assert.AreEqual(2, BoundaryCrossingDiff.Capture(model).Single().Boundaries.Count);
            string path = this.SaveFixture(model);
            string before = File.ReadAllText(path);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            Assert.AreEqual(before, File.ReadAllText(path));
        }

        /// <summary>A refused multi-page operation leaves the original in-memory geometry untouched.</summary>
        [TestMethod]
        public void SharedLayoutRefusalIsAtomicInMemory()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            model.DrawingSurfaceList.Add(LayoutFixture(overlapping: true).DrawingSurfaceList[0]);
            string before = Geometry(model);

            bool success = LayoutOperations.TryApply(model.DrawingSurfaceList, null, out int moved, out string? error);

            Assert.IsFalse(success);
            Assert.AreEqual(0, moved);
            StringAssert.Contains(error, "No pages were changed");
            Assert.AreEqual(before, Geometry(model));
        }

        /// <summary>Scoping layout to a safe page does not arrange an unsafe sibling.</summary>
        [TestMethod]
        public void LayoutCanScopeToOnePage()
        {
            ThreatModel model = LayoutFixture(overlapping: false);
            model.DrawingSurfaceList.Add(LayoutFixture(overlapping: true).DrawingSurfaceList[0]);
            string path = this.SaveFixture(model);

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path, "--page", "1" })).Exit);

            (ThreatModel after, _) = CliModelLoader.Load(path);
            Assert.IsTrue(BoundaryCrossingDiff.Compare(model, after).IsEmpty);
            Assert.AreEqual(
                model.DrawingSurfaceList[1].Borders.Values.OfType<BorderBoundary>().First().Left,
                after.DrawingSurfaceList[1].Borders.Values.OfType<BorderBoundary>().First().Left);
        }

        /// <summary>Boundary placement refuses a clipped shape rather than claiming it is contained.</summary>
        [TestMethod]
        public void AddBoundaryRefusesAnOversizedMemberWithoutWriting()
        {
            string path = this.NewModel();
            Assert.AreEqual(0, Capture(() => AddCommand.Run(new[] { "boundary", path, "--alias", "TB" })).Exit);
            string before = File.ReadAllText(path);

            string[] arguments = new[]
            {
                "process", path, "--name", "Oversized", "--boundary", "TB", "--width", "400", "--height", "200",
            };
            Assert.AreEqual(1, Capture(() => AddCommand.Run(arguments)).Exit);

            Assert.AreEqual(before, File.ReadAllText(path));
        }

        /// <summary>Canonical JSON layout patches geometry instead of rewriting identities or author state.</summary>
        [TestMethod]
        public void LayoutPreservesCanonicalJsonIdentityAndMetadata()
        {
            const string Json = """
                {"schema":"tmforge-json","version":"0.1",
                 "elements":[{"id":"source","kind":"process","name":"A","x":600,"y":600,"width":100,"height":60},
                             {"id":"target","kind":"process","name":"B","x":100,"y":100,"width":100,"height":60}],
                 "flows":[{"id":"f","source":"source","target":"target","name":"Request","labelOffset":{"x":20,"y":30}}],
                 "analysis":{"disabledRuleIds":["TM1003"],"expectedPacks":[{"id":"policy","fingerprint":"sha256:pinned"}]},
                 "threats":[{"id":"manual:review","manual":true,"state":"Accepted","title":"Decision","justification":"Reviewed"}],
                 "extension":{"ownedBy":"author"}}
                """;
            string path = Path.Join(this.WorkingDirectory, "layout.tmforge.json");
            File.WriteAllText(path, Json);

            Assert.AreEqual(0, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            using JsonDocument before = JsonDocument.Parse(Json);
            using JsonDocument after = JsonDocument.Parse(File.ReadAllText(path));
            Assert.AreEqual("source", after.RootElement.GetProperty("elements")[0].GetProperty("id").GetString());
            Assert.AreNotEqual(600, after.RootElement.GetProperty("elements")[0].GetProperty("x").GetInt32());
            foreach (string field in new[] { "flows", "analysis", "threats", "extension" })
            {
                Assert.IsTrue(JsonElement.DeepEquals(before.RootElement.GetProperty(field), after.RootElement.GetProperty(field)), field);
            }
        }

        /// <summary>Duplicate wire ids must be refused before the reader silently rekeys the duplicate.</summary>
        [TestMethod]
        public void LayoutRefusesDuplicateCanonicalJsonIdsWithoutWriting()
        {
            const string Json = """
                {"schema":"tmforge-json","version":"0.1","elements":[
                    {"id":"p","kind":"process","x":100,"y":100,"width":100,"height":60},
                    {"id":"p","kind":"process","x":600,"y":100,"width":100,"height":60}],"flows":[]}
                """;
            string path = Path.Join(this.WorkingDirectory, "duplicate.tmforge.json");
            File.WriteAllText(path, Json);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path })).Exit);

            Assert.AreEqual(Json, File.ReadAllText(path));
        }

        /// <summary>JSON cannot store engine label handles, so labels-only reports a non-persisted no-op.</summary>
        [TestMethod]
        public void LayoutJsonLabelsOnlyReportsNoPersistedChange()
        {
            const string Json = """
                {"schema":"tmforge-json","version":"0.1","elements":[
                    {"id":"p","kind":"process","x":100,"y":100,"width":100,"height":60}],"flows":[],
                 "extension":"retain"}
                """;
            string path = Path.Join(this.WorkingDirectory, "labels.tmforge.json");
            File.WriteAllText(path, Json);

            (int exit, string output) = Capture(() => LayoutCommand.Run(new[] { path, "--labels", "--json" }));

            Assert.AreEqual(0, exit);
            Assert.AreEqual(Json, File.ReadAllText(path));
            using JsonDocument report = JsonDocument.Parse(output);
            Assert.IsFalse(report.RootElement.GetProperty("data").GetProperty("labelsPersisted").GetBoolean());
            Assert.AreEqual(0, report.RootElement.GetProperty("data").GetProperty("labelsMoved").GetInt32());
        }

        /// <summary>Invalid spacing must be rejected, not ignored or allowed to overlap components.</summary>
        /// <param name="spacing">The invalid spacing argument.</param>
        [TestMethod]
        [DataRow("0")]
        [DataRow("-1")]
        [DataRow("2147483647")]
        [DataRow("not-a-number")]
        public void LayoutRejectsInvalidSpacingWithoutWriting(string spacing)
        {
            string path = this.SaveFixture(LayoutFixture(overlapping: false));
            string before = File.ReadAllText(path);

            Assert.AreEqual(1, Capture(() => LayoutCommand.Run(new[] { path, "--node-spacing", spacing })).Exit);

            Assert.AreEqual(before, File.ReadAllText(path));
        }

        /// <summary>Initial planning uses explicit parents, isolates pages and leaves the input untouched.</summary>
        [TestMethod]
        public void LayoutPlanIsReadOnlyAndPreservesNestedMembership()
        {
            const string Input = """
                {"pages":[
                  {"id":"A","boundaries":[{"id":"outer","name":"Tenant"},{"id":"inner","name":"Service","parentId":"outer"}],
                   "elements":[{"id":"p","name":"Worker","parentId":"inner"},{"id":"q","name":"Queue","parentId":"outer"}],
                   "flows":[{"id":"f","sourceId":"p","targetId":"q","name":"Publish"}]},
                  {"id":"B","boundaries":[],"elements":[{"id":"r","name":"Worker"}],"flows":[]}
                ]}
                """;
            string path = Path.Join(this.WorkingDirectory, "topology.json");
            File.WriteAllText(path, Input);
            string[] args = { "layout", "--plan", path, "--restarts", "3", "--seed", "7", "--json" };
            (int exit, string output) = Capture(() => Program.Main(args));
            Assert.AreEqual(0, exit);
            Assert.AreEqual(output, Capture(() => Program.Main(args)).Stdout);
            Assert.AreEqual(Input, File.ReadAllText(path));
            using JsonDocument document = JsonDocument.Parse(output);
            JsonElement data = document.RootElement.GetProperty("data");
            foreach (string collection in new[] { "pages", "baseline" })
            {
                JsonElement pages = data.GetProperty(collection);
                Assert.AreEqual(2, pages.GetArrayLength());
                JsonElement boxes = pages[0].GetProperty("boxes");
                Assert.AreEqual(4, boxes.EnumerateObject().Count());
                Assert.IsTrue(boxes.GetProperty("inner")[1].GetDouble() >= boxes.GetProperty("outer")[1].GetDouble() + 60);
                Assert.IsTrue(boxes.GetProperty("p")[1].GetDouble() >= boxes.GetProperty("inner")[1].GetDouble() + 60);
                Assert.AreEqual("r", pages[1].GetProperty("boxes").EnumerateObject().Single().Name);
            }
        }

        /// <summary>Long labels reserve every crossed gap, even on a back edge, up to the canvas-safe cap.</summary>
        /// <param name="characters">Displayed label length.</param>
        /// <param name="gap">Expected gap per column.</param>
        [TestMethod]
        [DataRow(154, 384)]
        [DataRow(1000, 420)]
        public void LayoutPlanUsesAllSpannedGaps(int characters, int gap)
        {
            foreach ((string source, string target) in new[] { ("P1", "P3"), ("P3", "P1") })
            {
                LayoutPlanner.Page page = PlanPage(3, new[] { (1, 2), (2, 3) });
                LayoutPlanner.Flow span = new LayoutPlanner.Flow { Id = "span", Name = new string('x', characters), SourceId = source, TargetId = target };
                LayoutPlanner.Placement result = LayoutPlanner.Generate(
                    new[] { new LayoutPlanner.Page { Elements = page.Elements, Flows = page.Flows.Append(span).ToArray() } }, 0, 0).Pages.Single();
                Assert.AreEqual(250.0 + gap, result.Boxes["P2"][0] - result.Boxes["P1"][0]);
                Assert.AreEqual(250.0 + gap, result.Boxes["P3"][0] - result.Boxes["P2"][0]);
                Assert.IsTrue(result.Warnings.Any(warning => warning.Contains("overlaps P2", StringComparison.Ordinal)));
            }
        }

        /// <summary>Equal endpoints are only a scoring optimization, not a license to lose connectors.</summary>
        [TestMethod]
        public void LayoutPlanWeightsParallelCrossingsAndRetainsTheOriginalSeed()
        {
            (int, int)[] pairs = { (1, 2), (1, 4), (2, 3), (2, 5), (5, 1), (5, 2), (5, 4) };
            LayoutPlanner.Page page = PlanPage(5, pairs);
            string before = JsonSerializer.Serialize(page);
            LayoutPlanner.Placement original = LayoutPlanner.Generate(new[] { page }, 0, 0).Pages.Single();
            LayoutPlanner.Placement parallel = LayoutPlanner.Generate(new[] { PlanPage(5, pairs.Concat(pairs).ToArray()) }, 0, 0).Pages.Single();
            Assert.AreEqual(1, original.Crossings);
            Assert.AreEqual(4 * original.Crossings, parallel.Crossings);
            Assert.AreEqual(2 * original.Length, parallel.Length);
            var result = LayoutPlanner.Generate(new[] { page }, 8, 0);
            Assert.IsNotNull(result.Baseline);
            Assert.AreEqual(JsonSerializer.Serialize(original), JsonSerializer.Serialize(result.Baseline.Single()));
            Assert.AreEqual(0, result.Pages.Single().Crossings);
            Assert.AreEqual(before, JsonSerializer.Serialize(page));
        }

        /// <summary>Reorder connected groups without letting the last restart change the original plan.</summary>
        [TestMethod]
        public void LayoutPlanRefinesGroupedFanInWithoutMovingMembersBetweenZones()
        {
            var workers = Enumerable.Range(4, 52);
            var edges = workers.Select(i => (i, 1 + (i % 3)))
                .Concat(workers.Where(i => i % 6 == 1).Select(i => (i, 1 + ((i + 1) % 3))))
                .Concat(new[] { (1, 2), (2, 3), (3, 1) });
            LayoutPlanner.Page page = new LayoutPlanner.Page
            {
                Boundaries = Enumerable.Range(1, 3).Select(i => new LayoutPlanner.Shape { Id = $"B{i}", Name = $"Zone {i}" }).ToArray(),
                Elements = Enumerable.Range(1, 55).Select(i => new LayoutPlanner.Shape
                {
                    Id = $"P{i}",
                    Name = $"Worker {i}",
                    ParentId = $"B{1 + ((i - 1) % 3)}",
                }).ToArray(),
                Flows = edges.Select((pair, i) => new LayoutPlanner.Flow
                {
                    Id = $"F{i + 1}",
                    Name = $"Send {i + 1}",
                    SourceId = $"P{pair.Item1}",
                    TargetId = $"P{pair.Item2}",
                }).ToArray(),
            };

            var original = LayoutPlanner.Generate(new[] { page }, 0, 0).Pages.Single();
            var restarted = LayoutPlanner.Generate(new[] { page }, 2, 7);
            Assert.IsNotNull(restarted.Baseline);
            Assert.AreEqual(JsonSerializer.Serialize(original), JsonSerializer.Serialize(restarted.Baseline.Single()));
            Assert.IsTrue(original.Crossings < page.Flows.Count, "The initial grid had 130 crossings for 63 flows.");
            foreach (var placement in restarted.Pages.Append(original))
            {
                foreach (var item in page.Elements)
                {
                    Assert.IsNotNull(item.ParentId);
                    double[] outer = placement.Boxes[item.ParentId];
                    double[] box = placement.Boxes[item.Id];
                    Assert.IsTrue(box[0] >= outer[0] + 30 && box[1] >= outer[1] + 60);
                    Assert.IsTrue(box[0] + box[2] <= outer[0] + outer[2] - 30 && box[1] + box[3] <= outer[1] + outer[3] - 30);
                }
            }
        }

        /// <summary>Size-constrained planning wraps or compacts without losing or overlapping shapes.</summary>
        [TestMethod]
        public void LayoutPlanFitsDenseMembershipWithinTheCanvas()
        {
            LayoutPlanner.Page page = new LayoutPlanner.Page
            {
                Boundaries = new[] { new LayoutPlanner.Shape { Id = "B", Name = "Shared boundary" } },
                Elements = Enumerable.Range(1, 128).Select(i => new LayoutPlanner.Shape { Id = $"P{i}", Name = $"Worker {i}", ParentId = "B" }).ToArray(),
                Flows = Enumerable.Range(1, 12).Select(i => new LayoutPlanner.Flow
                {
                    Id = $"F{i}",
                    Name = $"Send item {i}",
                    SourceId = "P1",
                    TargetId = $"P{2 + (i % 4)}",
                }).ToArray(),
            };
            LayoutPlanner.Placement placement = LayoutPlanner.Generate(new[] { page }, 0, 0).Pages.Single();
            Assert.AreEqual(page.Elements.Count + 1, placement.Boxes.Count);
            double[] outer = placement.Boxes["B"];
            Assert.IsTrue(outer[0] + outer[2] <= 1890 && outer[1] + outer[3] <= 2090);
            double[][] boxes = page.Elements.Select(item => placement.Boxes[item.Id]).ToArray();
            for (int index = 0; index < boxes.Length; index++)
            {
                double[] box = boxes[index];
                Assert.IsTrue(box[0] > outer[0] && box[1] > outer[1] + 24);
                Assert.IsTrue(box[0] + box[2] < outer[0] + outer[2] && box[1] + box[3] < outer[1] + outer[3]);
                foreach (double[] other in boxes.Take(index))
                {
                    Assert.IsTrue(box[0] + box[2] <= other[0] || other[0] + other[2] <= box[0]
                        || box[1] + box[3] <= other[1] || other[1] + other[3] <= box[1]);
                }
            }
        }

        /// <summary>Reject invalid topology and option mixing before emitting partial geometry.</summary>
        [TestMethod]
        public void LayoutPlanRefusesInvalidTopologyAndMixedModes()
        {
            string path = Path.Join(this.WorkingDirectory, "bad.json");
            foreach (string page in new[]
            {
                """{"id":"a","boundaries":[],"elements":[{"id":"p","name":"P","parentId":"missing"}],"flows":[]}""",
                """{"id":"a","boundaries":[{"id":"b","name":"B","parentId":"b"}],"elements":[],"flows":[]}""",
                """{"id":"a","boundaries":[],"elements":[{"id":"p","name":"P"},{"id":"p","name":"Q"}],"flows":[]}""",
                """{"id":"a","boundaries":[],"elements":[],"flows":[{"id":"f","name":"F","sourceId":"p","targetId":"q"}]}""",
                """{"id":"a","boundaries":[],"elements":[],"flows":[],"unexpected":true}""",
            })
            {
                string json = "{\"pages\":[" + page + "]}";
                File.WriteAllText(path, json);
                Assert.AreEqual((1, string.Empty), Capture(() => Program.Main(new[] { "layout", "--plan", path, "--json" })));
                Assert.AreEqual(json, File.ReadAllText(path));
            }

            File.WriteAllText(path, """{"pages":[{"id":"","boundaries":[],"elements":[],"flows":[]}]}""");
            foreach (string option in new[] { "--labels", "--check", "--page=1", "--restarts=-1", "--restarts=65", "--seed=x" })
            {
                Assert.AreEqual(1, Capture(() => Program.Main(new[] { "layout", "--plan", path, option })).Exit);
            }

            Assert.AreEqual(1, Capture(() => Program.Main(new[] { "layout", path, "--restarts=1" })).Exit);
        }

        private static LayoutPlanner.Page PlanPage(int count, (int From, int To)[] edges)
        {
            return new LayoutPlanner.Page
            {
                Elements = Enumerable.Range(1, count).Select(i => new LayoutPlanner.Shape { Id = $"P{i}", Name = $"Node {i}" }).ToArray(),
                Flows = edges.Select((pair, i) => new LayoutPlanner.Flow { Id = $"F{i}", Name = "hop", SourceId = $"P{pair.From}", TargetId = $"P{pair.To}" }).ToArray(),
            };
        }

        private static string Geometry(ThreatModel model)
        {
            return JsonSerializer.Serialize(model.DrawingSurfaceList.Select(surface => new
            {
                shapes = surface.Borders.Values.OfType<DrawingElement>().Select(element => new
                {
                    element.Guid, element.Left, element.Top, element.Width, element.Height,
                }),
                lines = surface.Lines.Values.OfType<LineElement>().Select(line => new
                {
                    line.Guid, line.SourceX, line.SourceY, line.TargetX, line.TargetY, line.HandleX, line.HandleY,
                }),
            }));
        }

        private static ThreatModel LayoutFixture(bool overlapping)
        {
            ThreatModel model = new ThreatModel();
            DrawingSurfaceModel surface = new DrawingSurfaceModel { Header = "Layout", Guid = Guid.NewGuid() };
            model.DrawingSurfaceList.Add(surface);
            DiagramEditor editor = new DiagramEditor(model);
            Guid source = editor.AddElement(surface, StencilKind.Process, 340, 250);
            Guid target = editor.AddElement(surface, StencilKind.Process, 760, 250);
            editor.SetElementName(surface, source, "Source");
            editor.SetElementName(surface, target, "Target");
            Guid flow = editor.AddConnector(surface, source, target);
            editor.SetElementName(surface, flow, "Request");
            AddFixtureBoundary(surface, 100, 100, 400, 400, "First");
            if (overlapping)
            {
                AddFixtureBoundary(surface, 300, 100, 400, 400, "Second");
            }

            return model;
        }

        private static void AddFixtureBoundary(DrawingSurfaceModel surface, int x, int y, int width, int height, string name)
        {
            BorderBoundary boundary = new BorderBoundary { Guid = Guid.NewGuid(), Left = x, Top = y, Width = width, Height = height };
            DiagramElementHelper.SetName(boundary, name);
            surface.Borders.Add(boundary.Guid, boundary);
        }

        private static string AddElement(string kind, string path, string name)
        {
            (int exit, string stdout) = Capture(() => AddCommand.Run(new[] { kind, path, "--name", name, "--json" }));
            Assert.AreEqual(0, exit);
            using JsonDocument document = JsonDocument.Parse(stdout);
            return document.RootElement.GetProperty("data").GetProperty("id").GetString() ?? string.Empty;
        }

        private static (DrawingElement First, DrawingElement Second) LoadPair(string path, string firstName, string secondName)
        {
            (ThreatModel model, _) = CliModelLoader.Load(path);
            DrawingSurfaceModel diagram = model.DrawingSurfaceList[0];
            DrawingElement first = FindByName(diagram, firstName);
            DrawingElement second = FindByName(diagram, secondName);
            return (first, second);
        }

        private static DrawingElement FindByName(DrawingSurfaceModel diagram, string name)
        {
            foreach (DrawingElement element in diagram.Borders.Values.OfType<DrawingElement>()
                .Where(element => string.Equals(DiagramElementHelper.GetName(element), name, StringComparison.Ordinal)))
            {
                return element;
            }

            throw new InvalidOperationException("Element not found: " + name);
        }

        private static (int Exit, string Stdout) Capture(Func<int> run)
        {
            using StringWriter outWriter = new StringWriter();
            using StringWriter errorWriter = new StringWriter();
            TextWriter originalOut = Console.Out;
            TextWriter originalError = Console.Error;
            Console.SetOut(outWriter);
            Console.SetError(errorWriter);
            try
            {
                int exit = run();
                return (exit, outWriter.ToString());
            }
            finally
            {
                Console.SetOut(originalOut);
                Console.SetError(originalError);
            }
        }

        private string NewModel()
        {
            string path = Path.Join(this.WorkingDirectory, "model.tm7");
            Capture(() => NewCommand.Run(new[] { path, "--name", "Test" }));
            return path;
        }

        private string SaveFixture(ThreatModel model)
        {
            string path = Path.Join(this.WorkingDirectory, "layout.tm7");
            using FileStream stream = File.Create(path);
            model.Save(stream);
            return path;
        }
    }
}
