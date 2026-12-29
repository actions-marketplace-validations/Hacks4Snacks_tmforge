namespace ThreatModelForge.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using ThreatModelForge.Analysis;
    using ThreatModelForge.Editing;
    using ThreatModelForge.Formats;
    using ThreatModelForge.Model;
    using ThreatModelForge.Model.Abstracts;

    /// <summary>
    /// Arranges geometry on a candidate, checks it against the analyzer's actual trust-boundary
    /// semantics, and commits only when every requested page is safe. No rules are evaluated and no
    /// identities, properties, or threat-register entries are rewritten.
    /// </summary>
    public static class LayoutOperations
    {
        /// <summary>The maximum number of shapes in one arrangement request.</summary>
        public const int MaximumElements = 512;

        /// <summary>The maximum number of lines in one arrangement request.</summary>
        public const int MaximumLines = 1024;

        /// <summary>The maximum number of pages in one arrangement request.</summary>
        public const int MaximumPages = 32;

        private const int MaximumCoordinate = 1000000;
        private const int MaximumSize = 100000;
        private const long MaximumWork = 25000000;
        private const int RoutePadding = 2;
        private const int MinimumLaneGap = 12;
        private const int ExtraCrossingsPerObstacle = 2;

        /// <summary>Applies an explicit layout to a diagram file that stores connector geometry.</summary>
        /// <param name="path">The original file.</param>
        /// <param name="model">The loaded model.</param>
        /// <param name="format">The model's format provider.</param>
        /// <param name="diagrams">The selected pages of the model.</param>
        /// <param name="options">Layout metrics.</param>
        /// <param name="labelsOnly">Keep shapes and endpoints fixed.</param>
        /// <param name="labelsMoved">Number of named connectors placed.</param>
        /// <param name="error">The reason for refusing a layout.</param>
        /// <returns>Whether the layout was applied.</returns>
        public static bool TryApplyFile(
            string path,
            ThreatModel model,
            IThreatModelFormat format,
            IReadOnlyList<DrawingSurfaceModel> diagrams,
            LayoutOptions options,
            bool labelsOnly,
            out int labelsMoved,
            out string? error)
        {
            Action save = format is Tm7Format
                ? NativeTm7Document.PrepareLayout(path, model, labelsOnly ? null : diagrams)
                : () => AuthoringSupport.Save(model, path, format);
            if (labelsOnly)
            {
                labelsMoved = diagrams.Sum(diagram => RouteConnectors(diagram, options));
                error = null;
            }
            else if (!TryApply(diagrams, options, out labelsMoved, out error))
            {
                return false;
            }

            save();
            return true;
        }

        /// <summary>
        /// Tries to arrange all supplied pages atomically, or validates the supplied cleanup
        /// positions without rearranging them. A refused candidate leaves every page untouched.
        /// </summary>
        /// <param name="diagrams">The pages to arrange.</param>
        /// <param name="options">Spacing and label metrics, or the defaults.</param>
        /// <param name="labelsMoved">The number of labels moved on success.</param>
        /// <param name="error">The reason the arrangement was refused.</param>
        /// <param name="positions">Optional complete proposed placement to validate instead of generating a layout.</param>
        /// <returns>Whether every page could be arranged without changing its meaning.</returns>
        public static bool TryApply(
            IReadOnlyList<DrawingSurfaceModel> diagrams,
            LayoutOptions? options,
            out int labelsMoved,
            out string? error,
            IReadOnlyDictionary<Guid, LayoutElementDto>? positions = null)
        {
            if (diagrams == null)
            {
                throw new ArgumentNullException(nameof(diagrams));
            }

            labelsMoved = 0;
            LayoutOptions effective = options ?? new LayoutOptions();
            error = Validate(diagrams, effective);
            if (error != null)
            {
                return false;
            }

            if (positions != null && (positions.Count != diagrams.Sum(diagram => diagram.Borders.Count)
                || diagrams.SelectMany(diagram => diagram.Borders.Keys).Any(id => !positions.ContainsKey(id))))
            {
                error = "Proposed positions must name every selected element exactly once.";
                return false;
            }

            List<DrawingSurfaceModel> candidates = new List<DrawingSurfaceModel>();
            int moved = 0;
            foreach (DrawingSurfaceModel diagram in diagrams)
            {
                DrawingSurfaceModel candidate = CopyGeometry(diagram);
                if (positions == null)
                {
                    DiagramLayout.Apply(candidate, effective);
                    AvoidObstacles(candidate, effective);
                    moved += candidate.Lines.Values.OfType<Connector>().Count(line => Automatic(line)
                        && !line.HandleIsAtMidpoint && !string.IsNullOrWhiteSpace(DiagramElementHelper.GetName(line)));
                }
                else
                {
                    foreach (DrawingElement element in candidate.Borders.Values.OfType<DrawingElement>())
                    {
                        LayoutElementDto position = positions[element.Guid];
                        element.Left = position.X;
                        element.Top = position.Y;
                        element.Width = position.Width;
                        element.Height = position.Height;
                    }

                    error = Validate(new[] { candidate }, effective);
                    if (error != null)
                    {
                        return false;
                    }

                    DiagramGeometry.RerouteConnectors(candidate);
                }

                error = Validate(new[] { candidate }, effective) ?? FindSemanticChange(diagram, candidate);
                if (error != null)
                {
                    error += " No pages were changed. Keep the geometry and use label-only cleanup, or resolve the boundary placement explicitly.";
                    return false;
                }

                candidates.Add(candidate);
            }

            for (int index = 0; index < diagrams.Count; index++)
            {
                CommitGeometry(candidates[index], diagrams[index]);
            }

            labelsMoved = moved;
            return true;
        }

        /// <summary>
        /// Places automatic labels and routes obstructed curves on a fixed diagram. Does not move
        /// shapes, endpoints, authored bends or waypoints. Use on generation or explicit layout only.
        /// </summary>
        /// <param name="diagram">One page with its final attachment points.</param>
        /// <param name="options">Label metrics, or the defaults.</param>
        /// <returns>The number of named connectors whose handles changed.</returns>
        public static int RouteConnectors(DrawingSurfaceModel diagram, LayoutOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(diagram);
            LayoutOptions effective = options ?? new LayoutOptions();
            var before = diagram.Lines.Values.OfType<Connector>().Where(Automatic)
                .Select(line => (Line: line, line.HandleX, line.HandleY, line.HandleIsAtMidpoint)).ToArray();
            DiagramLabels.Deconflict(diagram, effective);
            var positioned = before.Where(entry => !entry.HandleIsAtMidpoint
                && (entry.HandleX != entry.Line.HandleX || entry.HandleY != entry.Line.HandleY)).ToArray();
            AvoidObstacles(diagram, effective);

            // Native XML has no authored-bend flag. Protect a stored bend that matches
            // neither automatic placement, then reserve its label for the other flows.
            HashSet<Guid> keep = positioned.Where(entry => entry.HandleX != entry.Line.HandleX || entry.HandleY != entry.Line.HandleY)
                .Select(entry => entry.Line.Guid).ToHashSet();
            if (keep.Count != 0)
            {
                foreach (var entry in before)
                {
                    bool locked = keep.Contains(entry.Line.Guid);
                    entry.Line.HandleX = locked ? entry.HandleX : 0;
                    entry.Line.HandleY = locked ? entry.HandleY : 0;
                }

                DiagramLabels.DeconflictUnplaced(diagram, effective);
                AvoidObstacles(diagram, effective, keep);
            }

            return before.Count(entry => (entry.Line.HandleX != entry.HandleX || entry.Line.HandleY != entry.HandleY)
                && !string.IsNullOrWhiteSpace(DiagramElementHelper.GetName(entry.Line)));
        }

        /// <summary>Finds unrelated components crossed by each native quadratic, without changing the page.</summary>
        /// <param name="diagram">The page to inspect.</param>
        /// <returns>Obstructed connector IDs and the IDs of the blocking shapes, in deterministic order.</returns>
        public static IReadOnlyList<(Guid FlowId, Guid[] ShapeIds)> InspectRoutes(DrawingSurfaceModel diagram)
        {
            ArgumentNullException.ThrowIfNull(diagram);
            DrawingElement[] shapes = Components(diagram);
            return diagram.Lines.Values.OfType<Connector>().OrderBy(line => line.Guid)
                .Select(line => (FlowId: line.Guid, ShapeIds: Obstacles(line, shapes).Select(shape => shape.Guid).OrderBy(id => id).ToArray()))
                .Where(item => item.ShapeIds.Length > 0).ToArray();
        }

        /// <summary>Tests a proposed quadratic against a rectangle without mutating the connector.</summary>
        /// <param name="line">The fixed endpoints.</param>
        /// <param name="left">Left side.</param>
        /// <param name="top">Top side.</param>
        /// <param name="right">Right side.</param>
        /// <param name="bottom">Bottom side.</param>
        /// <returns>Whether any part of the curve lies inside the rectangle.</returns>
        internal static bool CurveIntersects(Connector line, double left, double top, double right, double bottom)
            => new RouteBox(left, top, right, bottom).Intersects(line, line.HandleX, line.HandleY);

        /// <summary>Routes blocked automatic connectors after native export has positioned labels.</summary>
        /// <param name="diagram">A prepared page.</param>
        internal static void RouteExport(DrawingSurfaceModel diagram) => AvoidObstacles(diagram, new LayoutOptions());

        // Parameters where one coordinate of the quadratic reaches an edge. Zero
        // denotes a missing root; only roots strictly between the endpoints matter.
        private static (double First, double Second) Roots(double x0, double x1, double x2, double edge)
        {
            double a = x0 - (2 * x1) + x2;
            double b = x1 - x0;
            double c = x0 - edge;
            if (a == 0)
            {
                return b == 0 ? default : (-c / (2 * b), 0);
            }

            double discriminant = (b * b) - (a * c);
            if (discriminant < 0)
            {
                return default;
            }

            double root = Math.Sqrt(discriminant);
            return ((-b - root) / a, (-b + root) / a);
        }

        private static double At(double start, double handle, double end, double t)
            => ((1 - t) * (1 - t) * start) + (2 * (1 - t) * t * handle) + (t * t * end);

        private static bool Automatic(Connector line) => !line.BendOffset.HasValue && line.Waypoints is not { Count: > 0 }
            && (line.HandleIsAtMidpoint || !string.IsNullOrWhiteSpace(DiagramElementHelper.GetName(line)));

        private static DrawingElement[] Components(DrawingSurfaceModel diagram)
            => diagram.Borders.Values.OfType<DrawingElement>().Where(shape => shape is not BorderBoundary).ToArray();

        private static IEnumerable<DrawingElement> Obstacles(Connector line, DrawingElement[] shapes)
            => shapes.Where(shape => shape.Guid != line.SourceGuid && shape.Guid != line.TargetGuid
                && Hits(line, line.HandleX, line.HandleY, shape, 0));

        private static void AvoidObstacles(DrawingSurfaceModel diagram, LayoutOptions options, ISet<Guid>? keep = null)
        {
            if (options.LabelLanes == 0 || diagram.Lines.Count == 0 || diagram.Lines.Count > MaximumLines || diagram.Borders.Count > MaximumElements)
            {
                return;
            }

            Connector[] lines = diagram.Lines.Values.OfType<Connector>().OrderBy(line => line.Guid).ToArray();
            DrawingElement[] shapes = Components(diagram);
            var blocked = lines.Select((line, index) => (Line: line, Index: index))
                .Where(item => Automatic(item.Line) && keep?.Contains(item.Line.Guid) != true && item.Line.SourceGuid != item.Line.TargetGuid)
                .Select(item => (item.Line, item.Index, Hits: Obstacles(item.Line, shapes).Count()))
                .Where(item => item.Hits > 0)
                .OrderByDescending(item => item.Hits).ToArray();
            if (blocked.Length == 0)
            {
                return;
            }

            BorderBoundary[] boundaries = diagram.Borders.Values.OfType<BorderBoundary>().ToArray();
            RouteBox[] titles = boundaries.Select(boundary => RouteBox.Title(boundary, options)).Where(box => !box.Empty).ToArray();
            RouteBox[] zones = boundaries.Select(boundary => RouteBox.Of(boundary)).ToArray();
            LineBoundary[] dividers = diagram.Lines.Values.OfType<LineBoundary>().ToArray();
            int[] widths = lines.Select(line => DiagramElementHelper.GetName(line).Length * options.LabelCharacterWidth).ToArray();
            RouteBox[] labels = lines.Select((line, i) => RouteBox.Label(line, line.HandleX, line.HandleY, widths[i], options.LabelHeight)).ToArray();

            // Refine each choice locally once the neighboring arrows have settled.
            // Both passes share a single budget and leave clear connectors alone.
            int budget = Math.Min(2048, (int)(MaximumWork / (2 * blocked.Length * (diagram.Borders.Count + diagram.Lines.Count))));
            foreach (var item in blocked)
            {
                Route(item.Line, item.Index, refine: false);
            }

            foreach (var item in blocked.Reverse())
            {
                Route(item.Line, item.Index, refine: true);
            }

            void Route(Connector line, int index, bool refine)
            {
                if (!diagram.Borders.TryGetValue(line.SourceGuid, out object? from) || from is not DrawingElement source
                    || !diagram.Borders.TryGetValue(line.TargetGuid, out object? to) || to is not DrawingElement target)
                {
                    return;
                }

                double dx = (double)line.TargetX - line.SourceX;
                double dy = (double)line.TargetY - line.SourceY;
                double length = Math.Sqrt((dx * dx) + (dy * dy));
                if (length < 1)
                {
                    return;
                }

                Connector[] peers = lines.Where(other => other != line
                    && ((line.SourceGuid == other.SourceGuid && line.TargetGuid == other.TargetGuid)
                        || (line.SourceGuid == other.TargetGuid && line.TargetGuid == other.SourceGuid))).ToArray();

                // Even an intended crossing must not acquire an extra exit and re-entry.
                var crossings = zones.Select(zone => (Zone: zone, Count: zone.Trace(line, line.HandleX, line.HandleY).Crossings)).ToArray();
                var splits = dividers.Select(edge => (Edge: edge, Count: RouteCrossings(line, line.HandleX, line.HandleY, edge))).ToArray();
                var original = ConflictsWithNeighbors(line.HandleX, line.HandleY, labels[index]);
                var obstacles = Obstacles(line, shapes).ToHashSet();
                if (obstacles.Count == 0 && original.Crossings == 0)
                {
                    return;
                }

                int bestHits = obstacles.Count;
                double bestCost = original.Cost;
                (int X, int Y) best = (line.HandleX, line.HandleY);
                int remaining = budget;
                foreach ((int x, int y) in Handles(line, dx, dy, length, budget, refine))
                {
                    double deltaX = (double)x - line.HandleX;
                    double deltaY = (double)y - line.HandleY;
                    double cost = Math.Sqrt((deltaX * deltaX) + (deltaY * deltaY));
                    if (bestHits == 0 && cost >= bestCost)
                    {
                        continue;
                    }

                    // Allow for rounding of an attachment point on an odd-sized shape.
                    if (Hits(line, x, y, source, -1) || Hits(line, x, y, target, -1))
                    {
                        continue;
                    }

                    if (remaining-- == 0)
                    {
                        break;
                    }

                    RouteBox label = RouteBox.Label(line, x, y, widths[index], options.LabelHeight);
                    if (!label.OnCanvas || peers.Any(peer => Math.Abs((((double)x - peer.HandleX) * dy) - (((double)y - peer.HandleY) * dx)) < 2 * MinimumLaneGap * length)
                        || Conflicts(label, labels, index) || titles.Any(title => title.Overlaps(label) || title.Intersects(line, x, y)))
                    {
                        continue;
                    }

                    // A partial improvement may retain an existing obstruction but
                    // must never trade it for a different apparent participant.
                    int hits = 0;
                    foreach (DrawingElement shape in shapes)
                    {
                        if (label.Overlaps(shape))
                        {
                            hits = int.MaxValue;
                            break;
                        }

                        if (shape != source && shape != target && Hits(line, x, y, shape, RoutePadding))
                        {
                            if (!obstacles.Contains(shape) || ++hits > bestHits)
                            {
                                hits = int.MaxValue;
                                break;
                            }
                        }
                    }

                    if (hits > bestHits || (hits == bestHits && cost >= bestCost)
                        || crossings.Any(entry => entry.Zone.Trace(line, x, y).Crossings > entry.Count)
                        || splits.Any(entry => RouteCrossings(line, x, y, entry.Edge) != entry.Count))
                    {
                        continue;
                    }

                    // A completely clear route earns one extra crossing. A tie on
                    // obstacles must actually reduce crossings.
                    int cleared = obstacles.Count - hits;
                    int allowance = cleared == 0 ? -1 : (ExtraCrossingsPerObstacle * cleared) + (hits == 0 ? 1 : 0);
                    int limit = original.Crossings + allowance;
                    if (limit < 0)
                    {
                        continue;
                    }

                    var conflicts = ConflictsWithNeighbors(x, y, label, limit, hits == bestHits ? bestCost - cost : double.PositiveInfinity);
                    if (conflicts.Crossings > limit)
                    {
                        continue;
                    }

                    cost += conflicts.Cost;
                    if (hits < bestHits || cost < bestCost)
                    {
                        best = (x, y);
                        bestHits = hits;
                        bestCost = cost;
                    }
                }

                line.HandleX = best.X;
                line.HandleY = best.Y;
                labels[index] = RouteBox.Label(line, best.X, best.Y, widths[index], options.LabelHeight);

                (int Crossings, double Cost) ConflictsWithNeighbors(int x, int y, RouteBox label, int limit = int.MaxValue, double maxCost = double.PositiveInfinity)
                {
                    int crossed = 0;
                    double cost = 0;
                    for (int i = 0; i < lines.Length && cost < maxCost && crossed <= limit; i++)
                    {
                        if (i == index)
                        {
                            continue;
                        }

                        Connector other = lines[i];
                        if ((!labels[i].Empty && labels[i].Intersects(line, x, y))
                            || (!label.Empty && label.Intersects(other, other.HandleX, other.HandleY)))
                        {
                            cost += 2 * options.LabelHeight;
                        }

                        int intersections = RouteCrossings(line, x, y, other);
                        if (intersections != 0)
                        {
                            crossed += intersections;
                            cost += intersections * (peers.Contains(other) ? 36 : 12) * options.LabelHeight;
                        }
                    }

                    return (crossed, cost);
                }
            }
        }

        private static bool Hits(Connector line, int x, int y, DrawingElement shape, int padding)
            => RouteBox.Of(shape, padding).Intersects(line, x, y);

        private static bool Conflicts(RouteBox label, RouteBox[] labels, int index)
        {
            if (!label.Empty)
            {
                for (int other = 0; other < labels.Length; other++)
                {
                    if (other != index && labels[other].Overlaps(label))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static int RouteCrossings(Connector line, int x, int y, LineElement other)
        {
            if (Math.Max(x, Math.Max(line.SourceX, line.TargetX)) <= Math.Min(other.HandleX, Math.Min(other.SourceX, other.TargetX))
                || Math.Min(x, Math.Min(line.SourceX, line.TargetX)) >= Math.Max(other.HandleX, Math.Max(other.SourceX, other.TargetX))
                || Math.Max(y, Math.Max(line.SourceY, line.TargetY)) <= Math.Min(other.HandleY, Math.Min(other.SourceY, other.TargetY))
                || Math.Min(y, Math.Min(line.SourceY, line.TargetY)) >= Math.Max(other.HandleY, Math.Max(other.SourceY, other.TargetY)))
            {
                return 0;
            }

            // Test the proposed quadratic in the coordinate frame of the neighboring
            // segment. Curved neighbors are approximated with short chords.
            int segments = other.HandleIsAtMidpoint ? 1 : 16;
            int count = 0;
            double ax = other.SourceX;
            double ay = other.SourceY;
            for (int i = 1; i <= segments; i++)
            {
                double t = (double)i / segments;
                double bx = At(other.SourceX, other.HandleX, other.TargetX, t);
                double by = At(other.SourceY, other.HandleY, other.TargetY, t);
                double dx = bx - ax;
                double dy = by - ay;
                double side0 = (dx * (line.SourceY - ay)) - (dy * (line.SourceX - ax));
                double side1 = (dx * (y - ay)) - (dy * (x - ax));
                double side2 = (dx * (line.TargetY - ay)) - (dy * (line.TargetX - ax));
                if (Math.Min(side0, Math.Min(side1, side2)) < 0 && Math.Max(side0, Math.Max(side1, side2)) > 0)
                {
                    bool OnChord(double u)
                    {
                        if (u <= 1e-10 || u >= 1 - 1e-10)
                        {
                            return false;
                        }

                        double along = (dx * (At(line.SourceX, x, line.TargetX, u) - ax)) + (dy * (At(line.SourceY, y, line.TargetY, u) - ay));
                        return along >= 0 && along < (dx * dx) + (dy * dy);
                    }

                    var (first, second) = Roots(side0, side1, side2, 0);
                    count += (OnChord(first) ? 1 : 0) + (OnChord(second) ? 1 : 0);
                }

                ax = bx;
                ay = by;
            }

            return count;
        }

        private static IEnumerable<(int X, int Y)> Handles(Connector line, double dx, double dy, double length, int budget, bool refine)
        {
            // An R2 low-discrepancy sequence covers both sides of the chord even
            // when the budget cuts the search short. The second pass searches a
            // smaller region around the best handle, including narrow gaps.
            const double Step = 0.7548776662466927;
            double centerX = refine ? line.HandleX : line.SourceX + (dx / 2);
            double centerY = refine ? line.HandleY : line.SourceY + (dy / 2);
            double reach = refine ? Math.Min(0.5 * length, 240) : Math.Min(1.5 * length, 1280);
            double span = refine ? reach : 0.75 * length;
            for (int i = 0; i < 4 * budget; i++)
            {
                double position = ((2 * ((0.5 + (i * Step)) % 1)) - 1) * span;
                double normal = (2 * ((0.5 + (i * Step * Step)) % 1)) - 1;
                double offset = normal * Math.Abs(normal) * reach;
                double x = Math.Round(centerX + (((position * dx) - (offset * dy)) / length));
                double y = Math.Round(centerY + (((position * dy) + (offset * dx)) / length));
                if (x >= 10 && x <= 1990 && y >= 10 && y <= 2190)
                {
                    yield return ((int)x, (int)y);
                }
            }
        }

        private static string? Validate(
            IReadOnlyList<DrawingSurfaceModel> diagrams,
            LayoutOptions options)
        {
            if (diagrams.Count > MaximumPages
                || diagrams.Sum(diagram => (long)diagram.Borders.Count) > MaximumElements
                || diagrams.Sum(diagram => (long)diagram.Lines.Count) > MaximumLines)
            {
                return $"Arrangement is limited to {MaximumPages} pages, {MaximumElements} shapes and {MaximumLines} lines per request.";
            }

            if (!Within(options.OriginX, -MaximumCoordinate, MaximumCoordinate)
                || !Within(options.OriginY, -MaximumCoordinate, MaximumCoordinate)
                || !Within(options.NodeSpacing, 1, 4096)
                || !Within(options.LayerSpacing, 1, 4096)
                || !Within(options.BoundaryPadding, 1, 4096)
                || !Within(options.BoundaryHeaderHeight, 1, 4096)
                || !Within(options.MaxWidth, 120, MaximumSize)
                || !Within(options.LabelCharacterWidth, 1, 64)
                || !Within(options.LabelHeight, 1, 512)
                || !Within(options.LabelLaneSpacing, 1, 4096)
                || !Within(options.LabelLanes, 0, 3))
            {
                return "Invalid arrangement metrics: spacing, boundary padding and header height must be between 1 and 4096; all other metrics must be within their documented limits.";
            }

            HashSet<Guid> ids = new HashSet<Guid>();
            long work = 0;
            foreach (DrawingSurfaceModel diagram in diagrams)
            {
                // Bound the quadratic label search as well as the graph size. Its candidate count
                // is at most seven positions in each of seven lanes (DiagramLabels).
                long lines = diagram.Lines.Count;
                long shapes = diagram.Borders.Count;
                work += (49 * lines * (lines + shapes)) + (shapes * shapes) + (shapes * lines);
                if (work > MaximumWork)
                {
                    return "Arrangement exceeds the layout work budget. Split the diagram into smaller pages.";
                }

                foreach (KeyValuePair<Guid, object> entry in diagram.Borders)
                {
                    if (entry.Value is not DrawingElement element || entry.Key != element.Guid || !ids.Add(element.Guid))
                    {
                        return "Arrangement requires uniquely identified drawing elements.";
                    }

                    if (!Within(element.Left, -MaximumCoordinate, MaximumCoordinate)
                        || !Within(element.Top, -MaximumCoordinate, MaximumCoordinate)
                        || !Within(element.Width, 1, MaximumSize)
                        || !Within(element.Height, 1, MaximumSize)
                        || DiagramElementHelper.GetName(element).Length > 4096)
                    {
                        return "Arrangement requires positive shape sizes up to 100000, coordinates within +/-1000000 and names of at most 4096 characters.";
                    }
                }

                foreach (KeyValuePair<Guid, object> entry in diagram.Lines)
                {
                    if (entry.Value is not LineElement line
                        || (line is not Connector && line is not LineBoundary)
                        || entry.Key != line.Guid || !ids.Add(line.Guid))
                    {
                        return "Arrangement requires uniquely identified connectors or trust-boundary lines.";
                    }

                    if (!Within(line.SourceX, -MaximumCoordinate, MaximumCoordinate)
                        || !Within(line.SourceY, -MaximumCoordinate, MaximumCoordinate)
                        || !Within(line.TargetX, -MaximumCoordinate, MaximumCoordinate)
                        || !Within(line.TargetY, -MaximumCoordinate, MaximumCoordinate)
                        || DiagramElementHelper.GetName(line).Length > 4096)
                    {
                        return "Arrangement requires line endpoints within +/-1000000 and names of at most 4096 characters.";
                    }

                    if (line is Connector && (!diagram.Borders.ContainsKey(line.SourceGuid) || !diagram.Borders.ContainsKey(line.TargetGuid)))
                    {
                        return "Arrangement requires both endpoints of every flow to exist on its page.";
                    }

                    if (line is Connector && (diagram.Borders[line.SourceGuid] is BorderBoundary || diagram.Borders[line.TargetGuid] is BorderBoundary))
                    {
                        return "Arrangement requires flows to connect components, not trust boundaries. Use label-only cleanup for this page.";
                    }
                }
            }

            return null;
        }

        private static bool Within(int value, int minimum, int maximum) => value >= minimum && value <= maximum;

        private static DrawingSurfaceModel CopyGeometry(DrawingSurfaceModel source)
        {
            DrawingSurfaceModel copy = new DrawingSurfaceModel { Guid = source.Guid, Header = source.Header };
            foreach (DrawingElement original in source.Borders.Values.OfType<DrawingElement>())
            {
                // Layout uses bounding rectangles, not stencil rendering. These are geometry-only
                // proxies: the originals' types and properties are never replaced on commit.
                DrawingElement element = original is BorderBoundary ? new BorderBoundary() : new StencilRectangle();
                element.Guid = original.Guid;
                element.Left = original.Left;
                element.Top = original.Top;
                element.Width = original.Width;
                element.Height = original.Height;
                DiagramElementHelper.SetName(element, DiagramElementHelper.GetName(original));
                copy.Borders.Add(element.Guid, element);
            }

            foreach (LineElement original in source.Lines.Values.OfType<LineElement>())
            {
                LineElement line = original is LineBoundary ? new LineBoundary() : new Connector();
                line.Guid = original.Guid;
                line.SourceGuid = original.SourceGuid;
                line.TargetGuid = original.TargetGuid;
                line.SourceX = original.SourceX;
                line.SourceY = original.SourceY;
                line.TargetX = original.TargetX;
                line.TargetY = original.TargetY;
                line.HandleX = original.HandleX;
                line.HandleY = original.HandleY;
                if (line is Connector connector && original is Connector flow)
                {
                    if (flow.BendOffset.HasValue)
                    {
                        connector.BendOffset = flow.BendOffset;
                    }

                    connector.Waypoints = flow.Waypoints;
                }

                DiagramElementHelper.SetName(line, DiagramElementHelper.GetName(original));
                copy.Lines.Add(line.Guid, line);
            }

            return copy;
        }

        private static string? FindSemanticChange(DrawingSurfaceModel before, DrawingSurfaceModel after)
        {
            foreach (BorderBoundary boundary in before.Borders.Values.OfType<BorderBoundary>())
            {
                BorderBoundary placedBoundary = (BorderBoundary)after.Borders[boundary.Guid];
                foreach (DrawingElement element in before.Borders.Values.OfType<DrawingElement>().Where(element => element is not BorderBoundary))
                {
                    DrawingElement placed = (DrawingElement)after.Borders[element.Guid];
                    bool wasMember = boundary.Contains(element.Left + (element.Width / 2), element.Top + (element.Height / 2));
                    bool isMember = placedBoundary.Contains(placed.Left + (placed.Width / 2), placed.Top + (placed.Height / 2));
                    if (wasMember != isMember)
                    {
                        return $"Layout would change boundary membership of '{DiagramElementHelper.GetName(element)}' ({element.Guid}) in '{DiagramElementHelper.GetName(boundary)}' on page '{before.Header}'.";
                    }
                }

                foreach (Connector flow in before.Lines.Values.OfType<Connector>())
                {
                    Connector placed = (Connector)after.Lines[flow.Guid];
                    if (boundary.Contains(flow.SourceX, flow.SourceY) != placedBoundary.Contains(placed.SourceX, placed.SourceY)
                        || boundary.Contains(flow.TargetX, flow.TargetY) != placedBoundary.Contains(placed.TargetX, placed.TargetY))
                    {
                        return $"Layout would change the boundary side of an endpoint of flow '{DiagramElementHelper.GetName(flow)}' ({flow.Guid}) on page '{before.Header}'.";
                    }
                }
            }

            // Reuse the analysis implementation, including line-boundary intersections. Comparing
            // component centers alone misses both detached connector endpoints and boundary lines.
            ThreatModel original = new ThreatModel();
            original.DrawingSurfaceList.Add(before);
            ThreatModel candidate = new ThreatModel();
            candidate.DrawingSurfaceList.Add(after);
            CrossingDifference crossings = BoundaryCrossingDiff.Compare(original, candidate);
            if (!crossings.IsEmpty)
            {
                CrossingChange changed = crossings.Changes[0];
                return $"Layout would change trust-boundary crossings of flow '{changed.FlowName}' ({changed.FlowId}) on page '{before.Header}'.";
            }

            return null;
        }

        private static void CommitGeometry(DrawingSurfaceModel source, DrawingSurfaceModel target)
        {
            foreach (DrawingElement placed in source.Borders.Values.OfType<DrawingElement>())
            {
                DrawingElement original = (DrawingElement)target.Borders[placed.Guid];
                original.Left = placed.Left;
                original.Top = placed.Top;
                original.Width = placed.Width;
                original.Height = placed.Height;
            }

            foreach (Connector placed in source.Lines.Values.OfType<Connector>())
            {
                Connector original = (Connector)target.Lines[placed.Guid];
                original.SourceX = placed.SourceX;
                original.SourceY = placed.SourceY;
                original.TargetX = placed.TargetX;
                original.TargetY = placed.TargetY;
                original.HandleX = placed.HandleX;
                original.HandleY = placed.HandleY;
            }
        }

        private readonly record struct RouteBox(double Left, double Top, double Right, double Bottom)
        {
            public bool Empty => this.Left >= this.Right || this.Top >= this.Bottom;

            public bool OnCanvas => this.Empty || (this.Left >= 10 && this.Right <= 1990 && this.Top >= 10 && this.Bottom <= 2190);

            public static RouteBox Of(DrawingElement shape, int padding = 0) => new RouteBox(
                (double)shape.Left - padding,
                (double)shape.Top - padding,
                (double)shape.Left + shape.Width + padding,
                (double)shape.Top + shape.Height + padding);

            public static RouteBox Title(BorderBoundary boundary, LayoutOptions options)
            {
                int width = DiagramElementHelper.GetName(boundary).Length * options.LabelCharacterWidth;
                if (width == 0)
                {
                    return default;
                }

                return new RouteBox(
                    boundary.Left,
                    boundary.Top,
                    boundary.Left + Math.Min(width + 12, boundary.Width),
                    boundary.Top + options.BoundaryHeaderHeight);
            }

            public static RouteBox Label(Connector line, int handleX, int handleY, int width, int height)
            {
                if (width <= 0)
                {
                    return default;
                }

                // Reserve both the integer label box and the exact quadratic midpoint.
                double x = (line.SourceX + (2.0 * handleX) + line.TargetX) / 4;
                double y = (line.SourceY + (2.0 * handleY) + line.TargetY) / 4;
                int left = (int)x - (width / 2);
                int top = (int)y - (height / 2);
                return new RouteBox(
                    Math.Min(left, x - (width / 2.0)),
                    Math.Min(top, y - (height / 2.0)),
                    Math.Max(left + width, x + (width / 2.0)),
                    Math.Max(top + height, y + (height / 2.0)));
            }

            public bool Intersects(Connector line, int x, int y) => this.Trace(line, x, y).Inside;

            public bool Overlaps(RouteBox other) => !this.Empty && !other.Empty
                && this.Left < other.Right && other.Left < this.Right && this.Top < other.Bottom && other.Top < this.Bottom;

            public bool Overlaps(DrawingElement shape) => this.Overlaps(Of(shape));

            public (bool Inside, int Crossings) Trace(Connector line, int x, int y)
            {
                // The entire curve lies in the hull of the endpoints and handle.
                double minX = Math.Min(x, Math.Min(line.SourceX, line.TargetX));
                double maxX = Math.Max(x, Math.Max(line.SourceX, line.TargetX));
                double minY = Math.Min(y, Math.Min(line.SourceY, line.TargetY));
                double maxY = Math.Max(y, Math.Max(line.SourceY, line.TargetY));
                if (maxX <= this.Left || minX >= this.Right || maxY <= this.Top || minY >= this.Bottom)
                {
                    return default;
                }

                if (minX >= this.Left && maxX <= this.Right && minY >= this.Top && maxY <= this.Bottom)
                {
                    return (true, 0);
                }

                // Each edge gives at most two roots. Between consecutive roots the
                // curve stays on the same side, even for corner hits and tangencies.
                Span<double> cuts = stackalloc double[10];
                cuts[0] = 0;
                cuts[1] = 1;
                int count = 2;
                AddCuts(cuts, ref count, Roots(line.SourceX, x, line.TargetX, this.Left));
                AddCuts(cuts, ref count, Roots(line.SourceX, x, line.TargetX, this.Right));
                AddCuts(cuts, ref count, Roots(line.SourceY, y, line.TargetY, this.Top));
                AddCuts(cuts, ref count, Roots(line.SourceY, y, line.TargetY, this.Bottom));
                cuts[..count].Sort();
                int crossings = 0;
                bool? previous = null;
                for (int i = 1; i < count; i++)
                {
                    if (cuts[i] - cuts[i - 1] < 1e-12)
                    {
                        continue;
                    }

                    double t = (cuts[i - 1] + cuts[i]) / 2;
                    double px = At(line.SourceX, x, line.TargetX, t);
                    double py = At(line.SourceY, y, line.TargetY, t);
                    bool inside = px > this.Left && px < this.Right && py > this.Top && py < this.Bottom;
                    if (previous.HasValue && previous != inside)
                    {
                        crossings++;
                    }

                    previous = inside;
                }

                return (crossings > 0 || previous == true, crossings);
            }

            private static void AddCuts(Span<double> cuts, ref int count, (double First, double Second) roots)
            {
                if (roots.First > 0 && roots.First < 1)
                {
                    cuts[count++] = roots.First;
                }

                if (roots.Second > 0 && roots.Second < 1)
                {
                    cuts[count++] = roots.Second;
                }
            }
        }
    }
}
