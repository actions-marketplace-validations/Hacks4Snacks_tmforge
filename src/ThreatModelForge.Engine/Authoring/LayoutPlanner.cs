namespace ThreatModelForge.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Text.Json.Serialization;
    using ThreatModelForge.Editing;
    using ThreatModelForge.Model;
    using ThreatModelForge.Model.Abstracts;

    /// <summary>
    /// Plans initial rectangles from explicit containment, before a model has geometry.
    /// Unlike arrangement of an existing diagram, membership is never inferred from coordinates.
    /// </summary>
    public sealed class LayoutPlanner
    {
        private const int CanvasWidth = 1890;
        private const int CanvasHeight = 2090;
        private const int MaximumPasses = 12;
        private const int MaximumColumns = 6;
        private const int MaximumRouteSweeps = 3;
        private const int RouteWorkBudget = 100_000_000;
        private const int LabelWorkBudget = 72_000_000;
        private const int AspectWeight = 10;
        private const double PreferredAspect = 3;
        private static readonly LayoutOptions Metrics = new LayoutOptions();
        private static readonly LayoutOptions LabelClearance = new LayoutOptions { LabelHeight = Metrics.LabelHeight + 2 };

        private readonly string pageId;
        private readonly Node[] shapes;
        private readonly Node[] elements;
        private readonly Node[] groups;
        private readonly Node[] roots;
        private readonly (Flow Flow, Node Source, Node Target, int Width)[] links;
        private readonly Segment[] segments;
        private readonly int[][] neighbours;
        private readonly int trialLimit;
        private Column[] columns = Array.Empty<Column>();
        private (double Overflow, int Labels, double Penalty, int Crossings, double Length) best;
        private int trials;
        private bool compact;

        private LayoutPlanner(Page page)
        {
            this.pageId = page.Id;
            Dictionary<string, Node> nodes = new Dictionary<string, Node>(StringComparer.Ordinal);
            foreach (Shape shape in page.Boundaries.Concat(page.Elements))
            {
                if (shape == null || string.IsNullOrWhiteSpace(shape.Id) || shape.Name == null || shape.Name.Length > 4096
                    || !nodes.TryAdd(shape.Id, new Node(shape)))
                {
                    throw new ArgumentException("Layout requires unique shape IDs and names of at most 4096 characters.");
                }
            }

            HashSet<string> boundaries = page.Boundaries.Select(item => item.Id).ToHashSet(StringComparer.Ordinal);
            this.shapes = nodes.Values.ToArray();
            this.elements = page.Elements.Select(item => nodes[item.Id]).ToArray();
            foreach (Node node in this.shapes)
            {
                node.IsBoundary = boundaries.Contains(node.Shape.Id);
                if (node.Shape.ParentId is string parent)
                {
                    if (!boundaries.Contains(parent))
                    {
                        throw new ArgumentException($"Unknown parent boundary '{parent}' for '{node.Shape.Id}'.");
                    }

                    node.Parent = nodes[parent];
                }
            }

            foreach (Node node in this.shapes)
            {
                Node root = node;
                while (root.Parent != null)
                {
                    if (++node.Depth > boundaries.Count)
                    {
                        throw new ArgumentException($"Cyclic boundary hierarchy at '{node.Shape.Id}'.");
                    }

                    root = root.Parent;
                }

                node.Root = root;
            }

            this.groups = this.shapes.Where(node => node.IsBoundary)
                .OrderByDescending(node => node.Depth).ThenBy(node => node.Shape.Id, StringComparer.Ordinal).ToArray();
            foreach (Node group in this.groups)
            {
                group.Children = this.shapes.Where(node => node.Parent == group).OrderBy(node => node.Shape.Id, StringComparer.Ordinal).ToArray();
            }

            this.roots = this.shapes.Where(node => node.Parent == null)
                .OrderByDescending(node => node.IsBoundary).ThenBy(node => node.Shape.Id, StringComparer.Ordinal).ToArray();
            for (int index = 0; index < this.roots.Length; index++)
            {
                this.roots[index].Index = index;
            }

            HashSet<string> ids = new HashSet<string>(nodes.Keys, StringComparer.Ordinal);
            this.links = new (Flow, Node, Node, int)[page.Flows.Count];
            for (int index = 0; index < page.Flows.Count; index++)
            {
                Flow flow = page.Flows[index];
                if (flow == null || string.IsNullOrWhiteSpace(flow.Id) || !ids.Add(flow.Id) || flow.Name == null || flow.Name.Length > 4096
                    || flow.SourceId == null || !nodes.TryGetValue(flow.SourceId, out Node? source) || source.IsBoundary
                    || flow.TargetId == null || !nodes.TryGetValue(flow.TargetId, out Node? target) || target.IsBoundary)
                {
                    throw new ArgumentException("Layout requires unique flow IDs, labels of at most 4096 characters and two components on the same page.");
                }

                this.links[index] = (flow, source, target, flow.Name.Length * Metrics.LabelCharacterWidth);
            }

            // Parallel handoffs share geometry, not labels. Count each directed segment once
            // and weight its crossings by multiplicity without merging any authored flows.
            this.segments = this.links.Select((link, index) => (link.Source, link.Target, Index: index))
                .Where(link => link.Source != link.Target)
                .GroupBy(link => (link.Source, link.Target))
                .Select(group => new Segment(group.Key.Source, group.Key.Target, group.Count(), group.First().Index)).ToArray();
            this.neighbours = this.roots.Select(root => this.segments
                .Where(edge => edge.Source.Root == root && edge.Target.Root != root)
                .Select(edge => edge.Target.Root.Index).Distinct().OrderBy(index => index).ToArray()).ToArray();

            // Bound work deterministically even for dense pages and user-requested restarts.
            int work = this.shapes.Length + (this.elements.Length * this.links.Length) + (this.segments.Length * this.segments.Length / 2);
            this.trialLimit = Math.Min(20_000, RouteWorkBudget / Math.Max(1, work));
        }

        private int Padding => this.compact ? 12 : 30;

        private int Header => this.compact ? 24 : 30;

        private int Gap => this.compact ? 42 : 110;

        private int GroupGap => this.compact ? 24 : 56;

        /// <summary>Generate a deterministic placement for each page, retaining the baseline for native comparison.</summary>
        /// <param name="pages">Independent pages with explicit shape parents and directed flows.</param>
        /// <param name="restarts">Number of additional seeded starting layouts, from zero to 64.</param>
        /// <param name="seed">Reproducible seed for additional layouts.</param>
        /// <returns>The best placements and, when restarts were requested, the original unseeded placements.</returns>
        public static (IReadOnlyList<Placement> Pages, IReadOnlyList<Placement>? Baseline) Generate(IReadOnlyList<Page> pages, int restarts, int seed)
        {
            ArgumentNullException.ThrowIfNull(pages);
            if (restarts < 0 || restarts > 64)
            {
                throw new ArgumentOutOfRangeException(nameof(restarts), "Layout restarts must be between 0 and 64.");
            }

            if (pages.Count == 0 || pages.Count > LayoutOperations.MaximumPages
                || pages.Any(page => page?.Id == null || page.Boundaries == null || page.Elements == null || page.Flows == null)
                || pages.Select(page => page.Id).Distinct(StringComparer.Ordinal).Count() != pages.Count
                || pages.Sum(page => (long)page.Elements.Count + page.Boundaries.Count) > LayoutOperations.MaximumElements
                || pages.Sum(page => (long)page.Flows.Count) > LayoutOperations.MaximumLines)
            {
                throw new ArgumentException($"Layout requires 1 to {LayoutOperations.MaximumPages} distinct pages with boundaries, elements and flows; " +
                    $"at most {LayoutOperations.MaximumElements} shapes and {LayoutOperations.MaximumLines} flows in total.");
            }

            Placement[] results = new Placement[pages.Count];
            List<Placement>? baseline = restarts == 0 ? null : new List<Placement>(pages.Count);
            for (int index = 0; index < pages.Count; index++)
            {
                LayoutPlanner planner = new LayoutPlanner(pages[index]);
                results[index] = planner.Search(restarts, seed, out Placement original);
                baseline?.Add(original);
            }

            return (results, baseline);
        }

        private Placement Search(int restarts, int seed, out Placement baseline)
        {
            this.Refine(null);
            baseline = this.Capture();
            var score = this.best;
            if (score.Overflow > 0)
            {
                // Dense nested diagrams need label-sized components rather than scaling
                // the entire canvas (which would also scale text and boundary headers).
                this.compact = true;
                this.Refine(null);
                if (this.best.CompareTo(score) < 0)
                {
                    baseline = this.Capture();
                    score = this.best;
                }
                else
                {
                    this.compact = false;
                }
            }

            Placement selected = baseline;
            Random random = new Random(seed);
            for (int attempt = 0; attempt < restarts; attempt++)
            {
                this.Refine(random);
                if (this.best.CompareTo(score) < 0)
                {
                    selected = this.Capture();
                    score = this.best;
                }
            }

            if (this.links.Length == 0 || (!this.compact && (this.groups.All(group => group.Children.Length < 2)
                || (baseline.Crossings == 0 && selected.Crossings == 0))))
            {
                return selected;
            }

            // The last restart's permutation must not influence the unseeded moves.
            foreach (Node group in this.groups)
            {
                Array.Sort(group.Children, (left, right) => string.CompareOrdinal(left.Shape.Id, right.Shape.Id));
            }

            bool unchanged = selected == baseline;
            var original = this.RefinePlacement(baseline);
            baseline = original.Layout;
            if (unchanged)
            {
                return baseline;
            }

            var alternative = this.RefinePlacement(selected);
            return alternative.Cost.CompareTo(original.Cost) > 0 ? baseline : alternative.Layout;
        }

        private void Refine(Random? random)
        {
            foreach (Node element in this.elements)
            {
                element.Width = this.compact ? Math.Clamp(element.LabelWidth + 26, 94, 190) : 190;
                element.Height = this.compact ? (element.LabelWidth > 164 ? 64 : 48) : 70;
            }

            this.Layer(random);
            foreach (Node group in this.groups)
            {
                Array.Sort(group.Children, (left, right) => string.CompareOrdinal(left.Shape.Id, right.Shape.Id));
                random?.Shuffle(group.Children);
                var bestGrid = (double.PositiveInfinity, double.PositiveInfinity, double.PositiveInfinity);
                group.Columns = 1;
                for (int count = 1; count <= Math.Min(group.Children.Length, MaximumColumns); count++)
                {
                    this.Pack(group, count, false);
                    var score = (Math.Max(0, group.Width + Metrics.OriginX - CanvasWidth) + Math.Max(0, group.Height + Metrics.OriginY - CanvasHeight),
                        group.Aspect, group.Width * group.Height);
                    if (score.CompareTo(bestGrid) < 0)
                    {
                        bestGrid = score;
                        group.Columns = count;
                    }
                }

                this.Pack(group, group.Columns, false);
            }

            // A dense initial grid can pin a high-degree node to the edge. Give
            // routing a starting pass, then use the full label-first score.
            if (this.compact)
            {
                this.Optimize(1, false);
            }

            this.Optimize(MaximumPasses, true);
        }

        private void Optimize(int passes, bool labels)
        {
            this.best = (double.PositiveInfinity, 0, 0, 0, 0);
            this.trials = this.trialLimit;
            this.Improve(labels);
            for (int pass = 0; pass < passes && this.trials > 0; pass++)
            {
                bool improved = false;
                foreach (Node group in this.groups)
                {
                    improved |= this.Reorder(group.Children, labels);
                    for (int count = 1; count <= Math.Min(group.Children.Length, MaximumColumns) && this.trials > 0; count++)
                    {
                        int previous = group.Columns;
                        if (count == previous)
                        {
                            continue;
                        }

                        group.Columns = count;
                        if (this.Improve(labels))
                        {
                            improved = true;
                        }
                        else
                        {
                            group.Columns = previous;
                        }
                    }
                }

                foreach (Column column in this.columns)
                {
                    improved |= this.Reorder(column.Items, labels);
                }

                if (!improved)
                {
                    break;
                }
            }
        }

        private bool Reorder(Node[] items, bool labels)
        {
            // Visit nearby swaps first, then longer moves. Never enumerate n! permutations.
            bool improved = false;
            for (int distance = 1; distance < items.Length && this.trials > 0; distance++)
            {
                for (int left = 0; left + distance < items.Length && this.trials > 0; left++)
                {
                    int right = left + distance;
                    (items[left], items[right]) = (items[right], items[left]);
                    if (this.Improve(labels))
                    {
                        improved = true;
                    }
                    else
                    {
                        (items[left], items[right]) = (items[right], items[left]);
                    }
                }
            }

            return improved;
        }

        private void Layer(Random? random)
        {
            int[] order = Enumerable.Range(0, this.roots.Length).ToArray();
            if (this.compact)
            {
                order = order.OrderBy(index => this.neighbours[index].Length).ToArray();
            }

            random?.Shuffle(order);
            int[] state = new int[order.Length];
            Stack<int> sorted = new Stack<int>();
            void Visit(int index)
            {
                state[index] = 1;
                int[] next = this.neighbours[index];
                if (random != null)
                {
                    next = (int[])next.Clone();
                    random.Shuffle(next);
                }

                foreach (int target in next)
                {
                    if (state[target] == 0)
                    {
                        Visit(target);
                    }
                }

                sorted.Push(index);
            }

            foreach (int index in order)
            {
                if (state[index] == 0)
                {
                    Visit(index);
                }
            }

            // Reverse finishing order gives the forward DAG after discarding back edges.
            int[] layers = new int[order.Length];
            foreach (int index in sorted)
            {
                state[index] = 2;
                foreach (int target in this.neighbours[index])
                {
                    if (state[target] != 2)
                    {
                        layers[target] = Math.Max(layers[target], layers[index] + 1);
                    }
                }
            }

            this.columns = this.roots.GroupBy(node => layers[node.Index]).OrderBy(group => group.Key)
                .Select(group => new Column(group.ToArray(), this.Gap)).ToArray();
            foreach (Column column in this.columns)
            {
                random?.Shuffle(column.Items);
            }

            foreach (var link in this.links)
            {
                int source = layers[link.Source.Root.Index];
                int target = layers[link.Target.Root.Index];
                int span = Math.Abs(source - target);
                if (span == 0)
                {
                    continue;
                }

                double gap = (link.Width - (2 * this.Padding) - ((span - 1) * (190 + (2 * this.Padding)))) / (double)span;
                for (int index = Math.Min(source, target); index < Math.Max(source, target); index++)
                {
                    this.columns[index].Gap = Math.Max(this.columns[index].Gap, Math.Min(420, gap));
                }
            }
        }

        private void Pack(Node group, int count, bool place)
        {
            double width = Math.Max(this.compact ? 94 : 190, group.LabelWidth);
            double y = this.Padding + this.Header;
            for (int start = 0; start < group.Children.Length; start += count)
            {
                int end = Math.Min(start + count, group.Children.Length);
                double rowHeight = 0;
                double rowWidth = 0;
                bool nested = false;
                for (int index = start; index < end; index++)
                {
                    Node child = group.Children[index];
                    rowHeight = Math.Max(rowHeight, child.Height);
                    rowWidth += child.Width + (index == start ? 0 : this.Gap);
                    nested |= child.IsBoundary;
                }

                width = Math.Max(width, rowWidth);
                if (place)
                {
                    double x = group.X + this.Padding;
                    double extra = this.compact ? (group.Width - (2 * this.Padding) - rowWidth) / (end - start + 1) : 0;
                    for (int index = start; index < end; index++)
                    {
                        Node child = group.Children[index];
                        x += extra;
                        child.X = x;
                        child.Y = group.Y + y + ((rowHeight - child.Height) / 2);
                        x += child.Width + this.Gap;
                    }
                }

                y += rowHeight;
                if (end < group.Children.Length)
                {
                    y += nested ? this.GroupGap : (this.compact ? 20 : 34);
                }
            }

            group.Width = width + (2 * this.Padding);
            group.Height = y + this.Padding;
        }

        private void Place()
        {
            foreach (Node group in this.groups)
            {
                this.Pack(group, group.Columns, false);
            }

            foreach (Column column in this.columns)
            {
                column.Width = 0;
                column.Height = -this.GroupGap;
                foreach (Node root in column.Items)
                {
                    int extra = root.IsBoundary ? 0 : 2 * this.Padding;
                    column.Width = Math.Max(column.Width, root.Width + extra);
                    column.Height += root.Height + extra + this.GroupGap;
                }
            }

            double top = Metrics.OriginY;
            for (int start = 0; start < this.columns.Length;)
            {
                int end = start;
                double x = Metrics.OriginX;
                double height = 0;
                while (end < this.columns.Length && (end == start || x + this.columns[end].Width <= CanvasWidth))
                {
                    Column column = this.columns[end++];
                    height = Math.Max(height, column.Height);
                    x += column.Width + column.Gap;
                }

                x = Metrics.OriginX;
                for (int index = start; index < end; index++)
                {
                    Column column = this.columns[index];
                    double y = top + ((height - column.Height) / 2);
                    foreach (Node root in column.Items)
                    {
                        int pad = root.IsBoundary ? 0 : this.Padding;
                        root.X = x + ((column.Width - root.Width) / 2);
                        root.Y = y + pad;
                        y += root.Height + (2 * pad) + this.GroupGap;
                    }

                    x += column.Width + column.Gap;
                }

                top += height + this.GroupGap;
                start = end;
            }

            for (int index = this.groups.Length - 1; index >= 0; index--)
            {
                Node group = this.groups[index];
                this.Pack(group, group.Columns, true);
            }
        }

        private bool Improve(bool checkLabels)
        {
            this.trials--;
            this.Place();
            double right = 0;
            double bottom = 0;
            double excess = 0;
            foreach (Node node in this.shapes)
            {
                right = Math.Max(right, node.X + node.Width);
                bottom = Math.Max(bottom, node.Y + node.Height);
                if (node.IsBoundary)
                {
                    excess += Math.Max(0, node.Aspect - PreferredAspect);
                }
            }

            // These are the leading terms of the score. A losing prefix cannot be
            // rescued by any number of avoided crossings or a shorter connector.
            double overflow = Math.Max(0, right - CanvasWidth) + Math.Max(0, bottom - CanvasHeight);
            if (overflow > this.best.Overflow)
            {
                return false;
            }

            int limit = overflow == this.best.Overflow ? this.best.Labels : int.MaxValue;
            int labels = checkLabels ? this.Obstructions(limit, null) : 0;
            if (labels > limit)
            {
                return false;
            }

            double penalty = AspectWeight * excess;
            var (crossings, length) = this.MeasureRoutes(labels == limit ? this.best.Penalty - penalty : double.PositiveInfinity);
            var candidate = (overflow, labels, crossings + penalty, crossings, length);
            if (candidate.CompareTo(this.best) >= 0)
            {
                return false;
            }

            this.best = candidate;
            return true;
        }

        private (int Crossings, double Length) MeasureRoutes(double ceiling, IReadOnlyList<Connector>? attached = null)
        {
            int crossings = 0;
            double length = 0;
            for (int index = 0; index < this.segments.Length; index++)
            {
                Segment edge = this.segments[index];
                edge.Update(attached?[edge.Representative]);
                length += edge.Weight * (Math.Abs(edge.Dx) + Math.Abs(edge.Dy));
                for (int other = 0; other < index; other++)
                {
                    Segment prior = this.segments[other];
                    if (edge.Crosses(prior))
                    {
                        crossings += edge.Weight * prior.Weight;
                        if (crossings > ceiling)
                        {
                            return (int.MaxValue, double.PositiveInfinity);
                        }
                    }
                }
            }

            return (crossings, Math.Round(length, 3));
        }

        private int Obstructions(int limit, List<string>? warnings)
        {
            int count = 0;
            foreach (var link in this.links)
            {
                if (link.Width == 0)
                {
                    continue;
                }

                double x = (link.Source.CenterX + link.Target.CenterX) / 2;
                double y = (link.Source.CenterY + link.Target.CenterY) / 2;
                double half = link.Width / 2.0;
                foreach (Node node in this.elements)
                {
                    if (x - half < node.X + node.Width && node.X < x + half
                        && y - (Metrics.LabelHeight / 2.0) < node.Y + node.Height && node.Y < y + (Metrics.LabelHeight / 2.0))
                    {
                        warnings?.Add($"flow '{link.Flow.Id}' label overlaps {node.Shape.Id} in the straight-line layout");
                        if (++count > limit)
                        {
                            return count;
                        }
                    }
                }
            }

            return count;
        }

        private Placement Capture()
        {
            // The last trial can have lost. Materialize the accepted order, not its trial boxes.
            this.Place();
            return this.PlacementOf(this.best.Crossings, this.best.Length);
        }

        private Placement PlacementOf(int crossings, double length)
        {
            List<string> warnings = new List<string>();
            this.Obstructions(int.MaxValue, warnings);
            warnings.Sort(StringComparer.Ordinal);
            if (this.shapes.Any(node => node.X + node.Width > CanvasWidth || node.Y + node.Height > CanvasHeight))
            {
                warnings.Add($"canvas exceeds the tool's limit of {CanvasWidth}x{CanvasHeight} after wrapping; use page-local views without dropping model content");
            }

            return new Placement
            {
                Id = this.pageId,
                Boxes = this.shapes.ToDictionary(node => node.Shape.Id, node => new[] { node.X, node.Y, node.Width, node.Height }, StringComparer.Ordinal),
                Crossings = crossings,
                Length = length,
                Warnings = warnings,
            };
        }

        private (Placement Layout, (int Overlaps, int Crossings) Cost) RefinePlacement(Placement plan)
        {
            if (plan.Boxes.Values.Any(box => box[0] + box[2] > CanvasWidth || box[1] + box[3] > CanvasHeight))
            {
                return (plan, (int.MaxValue, int.MaxValue));
            }

            // Use the same endpoint rounding, alias ordering and parallel lanes as apply.
            // Only the finalists pay for full label placement; never serialize a trial model.
            DrawingSurfaceModel surface = new DrawingSurfaceModel();
            foreach (Node node in this.shapes)
            {
                node.Restore(plan);
                if (!node.IsBoundary)
                {
                    Guid id = AuthoringSupport.DeterministicId(node.Shape.Id);
                    surface.Borders.Add(id, new StencilRectangle { Guid = id, Width = (int)node.Width, Height = (int)node.Height });
                }
            }

            Connector[] lines = new Connector[this.links.Length];
            for (int index = 0; index < this.links.Length; index++)
            {
                var link = this.links[index];
                Connector connector = new Connector
                {
                    Guid = AuthoringSupport.DeterministicId(link.Flow.Id),
                    SourceGuid = AuthoringSupport.DeterministicId(link.Flow.SourceId),
                    TargetGuid = AuthoringSupport.DeterministicId(link.Flow.TargetId),
                };
                DiagramElementHelper.SetName(connector, link.Flow.Name);
                surface.Lines.Add(connector.Guid, connector);
                lines[index] = connector;
            }

            var components = this.elements.Select(node => (Node: node, Shape: (DrawingElement)surface.Borders[AuthoringSupport.DeterministicId(node.Shape.Id)])).ToArray();
            void Attach()
            {
                foreach (var component in components)
                {
                    component.Shape.Left = (int)Math.Round(component.Node.X);
                    component.Shape.Top = (int)Math.Round(component.Node.Y);
                }

                DiagramGeometry.RerouteConnectors(surface);
            }

            (int Count, long Area, int Tight, int Crossings, double Length) Measure(int crossings, double length)
            {
                Attach();
                DiagramLabels.Deconflict(surface);
                IReadOnlyList<LabelOverlap> overlaps = DiagramLabels.Inspect(surface);

                // Native label centers round to integers. Leave a pixel above and below
                // clear labels for viewers that draw the fractional curve midpoint.
                int tight = overlaps.Count == 0 ? DiagramLabels.Inspect(surface, LabelClearance).Count : 0;
                return (overlaps.Count, overlaps.Sum(item => (long)item.Area), tight, crossings, length);
            }

            var original = Measure(plan.Crossings, plan.Length);
            if (original.Count == 0 && (original.Tight == 0 || !this.compact))
            {
                return this.ReduceCrossings(plan, surface, lines, Attach);
            }

            if (!this.compact)
            {
                return (plan, (original.Count, int.MaxValue));
            }

            this.ExpandGroups();
            var initial = this.MeasureRoutes(double.PositiveInfinity);
            var current = Measure(initial.Crossings, initial.Length);
            int attempts = Math.Min(2048, LabelWorkBudget / (this.links.Length * (this.links.Length + this.elements.Length)));
            Random random = new Random(0);
            for (int i = 0; i < attempts && (current.Count > 0 || current.Tight > 0); i++)
            {
                Node node = this.shapes[i % this.shapes.Length];
                bool horizontal = (i / this.shapes.Length) % 2 == 0;
                var (min, max) = this.FreeRange(node, horizontal);
                double delta = Math.Round(min + (random.NextDouble() * (max - min)));
                if (min >= max || delta == 0)
                {
                    continue;
                }

                node.Move(horizontal, delta);
                var routes = this.MeasureRoutes(initial.Crossings);
                if (routes.Crossings <= initial.Crossings)
                {
                    var candidate = Measure(routes.Crossings, routes.Length);
                    if (candidate.CompareTo(current) < 0)
                    {
                        current = candidate;
                        continue;
                    }
                }

                node.Move(horizontal, -delta);
            }

            if (current.CompareTo(original) >= 0)
            {
                if (original.Count == 0)
                {
                    foreach (Node node in this.shapes)
                    {
                        node.Restore(plan);
                    }

                    return this.ReduceCrossings(plan, surface, lines, Attach);
                }

                return (plan, (original.Count, int.MaxValue));
            }

            Placement result = this.PlacementOf(current.Crossings, current.Length);
            return current.Count == 0 ? this.ReduceCrossings(result, surface, lines, Attach) : (result, (current.Count, int.MaxValue));
        }

        private (Placement Layout, (int Overlaps, int Crossings) Cost) ReduceCrossings(
            Placement plan, DrawingSurfaceModel surface, Connector[] lines, Action attach)
        {
            // Center lines can intersect inside a component. Score the clipped, rounded
            // endpoints that apply actually writes, and keep label work off losing trials.
            attach();
            int crossings = this.MeasureRoutes(double.PositiveInfinity, lines).Crossings;
            if (crossings == 0)
            {
                return (plan, (0, 0));
            }

            DiagramLabels.Deconflict(surface);
            int straightHits = this.BlockedRoutes();
            int curveHits = this.ObscuredCurves(lines);
            int labelChecks = Math.Min(1024, LabelWorkBudget / (2 * this.links.Length * (this.links.Length + this.elements.Length)));
            bool crossingsOnly = true;
            bool Improves()
            {
                attach();
                int candidate = this.MeasureRoutes(crossings, lines).Crossings;
                if (candidate > crossings || (crossingsOnly && candidate == crossings))
                {
                    return false;
                }

                int hits = this.BlockedRoutes();
                if ((candidate == crossings && hits >= straightHits) || this.MeasureRoutes(plan.Crossings).Crossings > plan.Crossings
                    || (plan.Warnings.Count == 0 && this.Obstructions(0, null) != 0))
                {
                    return false;
                }

                labelChecks--;
                DiagramLabels.Deconflict(surface);
                if (DiagramLabels.Inspect(surface).Count != 0 || !this.ClearMidpoints(lines))
                {
                    return false;
                }

                int actual = this.ObscuredCurves(lines);
                if (actual > curveHits)
                {
                    return false;
                }

                curveHits = actual;
                crossings = candidate;
                straightHits = hits;
                return true;
            }

            var frame = (
                Left: this.roots.Min(node => node.X),
                Top: this.roots.Min(node => node.Y),
                Right: this.roots.Max(node => node.X + node.Width),
                Bottom: this.roots.Max(node => node.Y + node.Height));
            bool changed = false;
            Random random = new Random(0);
            Func<bool> accept = Improves;
            int sweep = this.trialLimit + Math.Min(this.trialLimit, 16 * this.shapes.Length);
            for (int pass = 0; pass < MaximumRouteSweeps && labelChecks > 0 && crossings > 0; pass++)
            {
                int previous = crossings;
                for (int i = 0; i < sweep && labelChecks > 0 && crossings > 0; i++)
                {
                    Node node = this.shapes[i % this.shapes.Length];
                    if (!this.compact && node.Parent == null)
                    {
                        continue;
                    }

                    // Settle crossings before spending free slots on equal-crossing moves.
                    crossingsOnly = i < this.trialLimit / 2;
                    int round = i / this.shapes.Length;
                    if (i < this.trialLimit && round % 4 == 3)
                    {
                        changed |= this.TryExchange(node, round / 4, accept);
                        continue;
                    }

                    var (dx, dy) = this.ProposeOffset(node, i, random, frame);
                    if ((dx == 0 && dy == 0) || node.X + dx < frame.Left || node.Y + dy < frame.Top
                        || node.X + dx + node.Width > frame.Right || node.Y + dy + node.Height > frame.Bottom)
                    {
                        continue;
                    }

                    node.Translate(dx, dy);
                    if (Improves())
                    {
                        changed = true;
                    }
                    else
                    {
                        node.Translate(-dx, -dy);
                    }
                }

                if (crossings == previous)
                {
                    break;
                }
            }

            if (!changed)
            {
                return (plan, (0, crossings));
            }

            var preview = this.MeasureRoutes(double.PositiveInfinity);
            return (this.PlacementOf(preview.Crossings, preview.Length), (0, crossings));
        }

        private bool ClearMidpoints(Connector[] lines)
        {
            // The tool rounds centers to integers, but a viewer drawing the actual
            // quadratic midpoint can still cover part of a label by a fraction of a pixel.
            List<(double X, double Y, double Half)> labels = new List<(double, double, double)>(lines.Length);
            for (int index = 0; index < lines.Length; index++)
            {
                Connector line = lines[index];
                if (line.HandleX < 10 || line.HandleX > 1990 || line.HandleY < 10 || line.HandleY > 2190)
                {
                    return false;
                }

                double half = this.links[index].Width / 2.0;
                if (half == 0)
                {
                    continue;
                }

                double x = (line.SourceX + (2 * line.HandleX) + line.TargetX) / 4.0;
                double y = (line.SourceY + (2 * line.HandleY) + line.TargetY) / 4.0;
                foreach (Node node in this.elements)
                {
                    if (Math.Abs(node.CenterX - x) < half + (node.Width / 2)
                        && Math.Abs(node.CenterY - y) < (Metrics.LabelHeight + node.Height) / 2)
                    {
                        return false;
                    }
                }

                foreach (var other in labels)
                {
                    if (Math.Abs(x - other.X) < half + other.Half && Math.Abs(y - other.Y) < Metrics.LabelHeight)
                    {
                        return false;
                    }
                }

                labels.Add((x, y, half));
            }

            return true;
        }

        private int ObscuredCurves(Connector[] lines)
        {
            int count = 0;
            for (int index = 0; index < lines.Length; index++)
            {
                Connector line = lines[index];
                var link = this.links[index];
                foreach (Node node in this.elements)
                {
                    if (node != link.Source && node != link.Target
                        && LayoutOperations.CurveIntersects(line, node.X, node.Y, node.X + node.Width, node.Y + node.Height))
                    {
                        count++;
                    }
                }
            }

            return count;
        }

        private int BlockedRoutes()
        {
            int count = 0;
            foreach (Segment edge in this.segments)
            {
                foreach (Node node in this.elements)
                {
                    if (edge.PassesThrough(node))
                    {
                        count += edge.Weight;
                    }
                }
            }

            return count;
        }

        private bool TryExchange(Node node, int turn, Func<bool> accept)
        {
            Node[] siblings = node.Parent?.Children ?? this.roots;
            if (siblings.Length < 2)
            {
                return false;
            }

            int shift = 1 + (turn % (siblings.Length - 1));
            Node peer = siblings[(Array.IndexOf(siblings, node) + shift) % siblings.Length];

            // Reflect within the pair's extent to exchange even unequal subtrees
            // without resizing them or growing their parent.
            double x = Math.Min(node.X, peer.X) + Math.Max(node.X + node.Width, peer.X + peer.Width);
            double y = Math.Min(node.Y, peer.Y) + Math.Max(node.Y + node.Height, peer.Y + peer.Height);
            double dx = x - (2 * node.CenterX);
            double dy = y - (2 * node.CenterY);
            double peerX = x - (2 * peer.CenterX);
            double peerY = y - (2 * peer.CenterY);
            if (!this.Fits(node, dx, dy, peer) || !this.Fits(peer, peerX, peerY, node))
            {
                return false;
            }

            node.Translate(dx, dy);
            peer.Translate(peerX, peerY);
            if (accept())
            {
                return true;
            }

            node.Translate(-dx, -dy);
            peer.Translate(-peerX, -peerY);
            return false;
        }

        private (double X, double Y) ProposeOffset(
            Node node, int trial, Random random, (double Left, double Top, double Right, double Bottom) frame)
        {
            Node? parent = node.Parent;
            if (trial >= this.trialLimit)
            {
                // Leave space for hubs by also trying the corners and quarter points.
                int step = (trial - this.trialLimit) / this.shapes.Length;
                double fraction = (step % 4) / 4.0;
                var (across, down) = (step / 4) switch
                {
                    0 => (fraction, 0.0),
                    1 => (1.0, fraction),
                    2 => (1 - fraction, 1.0),
                    _ => (0.0, 1 - fraction),
                };
                double x = parent == null ? frame.Left : parent.X + this.Padding;
                double y = parent == null ? frame.Top : parent.Y + this.Padding + this.Header;
                double spanX = (parent == null ? frame.Right : parent.X + parent.Width - this.Padding) - x - node.Width;
                double spanY = (parent == null ? frame.Bottom : parent.Y + parent.Height - this.Padding) - y - node.Height;
                double dx = x - node.X + Math.Round(spanX * across);
                double dy = y - node.Y + Math.Round(spanY * down);
                return this.Fits(node, dx, dy, null) ? (dx, dy) : (0, 0);
            }

            int direction = (trial / this.shapes.Length) % 4;
            if (direction < 2)
            {
                bool horizontal = direction == 0;
                var (min, max) = this.FreeRange(node, horizontal);
                double offset = Math.Round(min + (random.NextDouble() * (max - min)));
                return min >= max ? (0, 0) : horizontal ? (offset, 0) : (0, offset);
            }

            double left = (parent?.X ?? 0) + this.Padding;
            double top = (parent?.Y ?? 0) + this.Padding + (parent == null ? 0 : this.Header);
            double width = (parent?.Width ?? CanvasWidth) - (2 * this.Padding) - node.Width;
            double height = (parent?.Height ?? CanvasHeight) - (2 * this.Padding) - (parent == null ? 0 : this.Header) - node.Height;
            for (int attempt = 0; attempt < 12 && width >= 0 && height >= 0; attempt++)
            {
                double dx = left + Math.Round(random.NextDouble() * width) - node.X;
                double dy = top + Math.Round(random.NextDouble() * height) - node.Y;
                if ((dx != 0 || dy != 0) && this.Fits(node, dx, dy, null))
                {
                    return (dx, dy);
                }
            }

            return (0, 0);
        }

        private bool Fits(Node node, double dx, double dy, Node? moving)
        {
            double x = node.X + dx;
            double y = node.Y + dy;
            foreach (Node sibling in node.Parent?.Children ?? this.roots)
            {
                if (sibling != node && sibling != moving && x < sibling.X + sibling.Width + this.Padding && sibling.X < x + node.Width + this.Padding
                    && y < sibling.Y + sibling.Height + this.Padding && sibling.Y < y + node.Height + this.Padding)
                {
                    return false;
                }
            }

            return true;
        }

        private void ExpandGroups()
        {
            // Open up cramped nested boxes within the free part of each parent.
            // Translate each subtree as a unit so no membership can change.
            foreach (Node group in this.groups.Reverse())
            {
                foreach (bool horizontal in new[] { true, false })
                {
                    var (min, max) = this.FreeRange(group, horizontal);
                    double size = horizontal ? group.Width : group.Height;
                    double growth = Math.Min(max - min, (PreferredAspect * (horizontal ? group.Height : group.Width)) - size);
                    if (growth < 2)
                    {
                        continue;
                    }

                    double shift = Math.Round(growth * min / (max - min));
                    foreach (Node child in group.Children)
                    {
                        double center = horizontal ? child.CenterX - group.X : child.CenterY - group.Y;
                        child.Move(horizontal, shift + Math.Round(growth * center / size));
                    }

                    if (horizontal)
                    {
                        group.X += shift;
                        group.Width += growth;
                    }
                    else
                    {
                        group.Y += shift;
                        group.Height += growth;
                    }
                }
            }
        }

        private (double Min, double Max) FreeRange(Node node, bool horizontal)
        {
            Node? parent = node.Parent;
            double left = (parent?.X ?? 0) + this.Padding;
            double top = (parent?.Y ?? 0) + this.Padding + (parent == null ? 0 : this.Header);
            double right = (parent == null ? CanvasWidth : parent.X + parent.Width) - this.Padding;
            double bottom = (parent == null ? CanvasHeight : parent.Y + parent.Height) - this.Padding;
            foreach (Node sibling in parent?.Children ?? this.roots)
            {
                if (sibling == node)
                {
                    continue;
                }

                if (horizontal && sibling.Y < node.Y + node.Height && node.Y < sibling.Y + sibling.Height)
                {
                    if (sibling.X < node.X)
                    {
                        left = Math.Max(left, sibling.X + sibling.Width + this.Padding);
                    }
                    else
                    {
                        right = Math.Min(right, sibling.X - this.Padding);
                    }
                }
                else if (!horizontal && sibling.X < node.X + node.Width && node.X < sibling.X + sibling.Width)
                {
                    if (sibling.Y < node.Y)
                    {
                        top = Math.Max(top, sibling.Y + sibling.Height + this.Padding);
                    }
                    else
                    {
                        bottom = Math.Min(bottom, sibling.Y - this.Padding);
                    }
                }
            }

            double min = horizontal ? left - node.X : top - node.Y;
            double max = horizontal ? right - node.X - node.Width : bottom - node.Y - node.Height;
            return (min, max);
        }

        /// <summary>A displayed shape and its optional immediate enclosing boundary.</summary>
        public sealed class Shape
        {
            /// <summary>Gets the stable page-local identity.</summary>
            public string Id { get; init; } = string.Empty;

            /// <summary>Gets the displayed label, including any visible prefix.</summary>
            [JsonRequired]
            public string Name { get; init; } = string.Empty;

            /// <summary>Gets the enclosing boundary identity, or null at the page root.</summary>
            public string? ParentId { get; init; }
        }

        /// <summary>A directed connector whose identity is independent of its displayed label.</summary>
        public sealed class Flow
        {
            /// <summary>Gets the stable flow identity.</summary>
            public string Id { get; init; } = string.Empty;

            /// <summary>Gets the source component identity.</summary>
            public string SourceId { get; init; } = string.Empty;

            /// <summary>Gets the target component identity.</summary>
            public string TargetId { get; init; } = string.Empty;

            /// <summary>Gets the full displayed label.</summary>
            [JsonRequired]
            public string Name { get; init; } = string.Empty;
        }

        /// <summary>A page's complete geometry input, without security properties or analysis.</summary>
        public sealed class Page
        {
            /// <summary>Gets the page identity.</summary>
            [JsonRequired]
            public string Id { get; init; } = string.Empty;

            /// <summary>Gets the explicitly nested boundaries.</summary>
            [JsonRequired]
            public IReadOnlyList<Shape> Boundaries { get; init; } = Array.Empty<Shape>();

            /// <summary>Gets the components and their immediate memberships.</summary>
            [JsonRequired]
            public IReadOnlyList<Shape> Elements { get; init; } = Array.Empty<Shape>();

            /// <summary>Gets the connectors on this page only.</summary>
            [JsonRequired]
            public IReadOnlyList<Flow> Flows { get; init; } = Array.Empty<Flow>();
        }

        /// <summary>Proposed geometry only. The native model still needs label and containment checks.</summary>
        public sealed class Placement
        {
            /// <summary>Gets the original page identity.</summary>
            public string Id { get; init; } = string.Empty;

            /// <summary>Gets the mapping from shape identity to [left, top, width, height].</summary>
            public IReadOnlyDictionary<string, double[]> Boxes { get; init; } = new Dictionary<string, double[]>();

            /// <summary>Gets the number of predicted straight-line crossings.</summary>
            public int Crossings { get; init; }

            /// <summary>Gets the total Manhattan connector length.</summary>
            public double Length { get; init; }

            /// <summary>Gets the preview warnings.</summary>
            public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
        }

        private sealed class Node
        {
            public Node(Shape shape)
            {
                this.Shape = shape;
                this.Root = this;
                this.LabelWidth = shape.Name.Length * Metrics.LabelCharacterWidth;
            }

            public Shape Shape { get; }

            public int LabelWidth { get; }

            public Node? Parent { get; set; }

            public Node Root { get; set; }

            public Node[] Children { get; set; } = Array.Empty<Node>();

            public int Depth { get; set; }

            public int Index { get; set; }

            public int Columns { get; set; }

            public bool IsBoundary { get; set; }

            public double X { get; set; }

            public double Y { get; set; }

            public double Width { get; set; }

            public double Height { get; set; }

            public double CenterX => this.X + (this.Width / 2);

            public double CenterY => this.Y + (this.Height / 2);

            public double Aspect => Math.Max(this.Width, this.Height) / Math.Min(this.Width, this.Height);

            public void Restore(Placement plan)
            {
                double[] box = plan.Boxes[this.Shape.Id];
                this.X = Math.Round(box[0]);
                this.Y = Math.Round(box[1]);
                this.Width = box[2];
                this.Height = box[3];
            }

            public void Move(bool horizontal, double delta)
                => this.Translate(horizontal ? delta : 0, horizontal ? 0 : delta);

            public void Translate(double dx, double dy)
            {
                this.X += dx;
                this.Y += dy;
                foreach (Node child in this.Children)
                {
                    child.Translate(dx, dy);
                }
            }
        }

        private sealed class Column
        {
            public Column(Node[] items, int gap)
            {
                this.Items = items;
                this.Gap = gap;
            }

            public Node[] Items { get; }

            public double Width { get; set; }

            public double Height { get; set; }

            public double Gap { get; set; }
        }

        private sealed class Segment
        {
            private double x;
            private double y;
            private double endX;
            private double endY;
            private double left;
            private double right;
            private double top;
            private double bottom;

            public Segment(Node source, Node target, int weight, int representative)
            {
                this.Source = source;
                this.Target = target;
                this.Weight = weight;
                this.Representative = representative;
            }

            public Node Source { get; }

            public Node Target { get; }

            public int Weight { get; }

            public int Representative { get; }

            public double Dx { get; private set; }

            public double Dy { get; private set; }

            public void Update(Connector? attached)
            {
                this.x = attached?.SourceX ?? this.Source.CenterX;
                this.y = attached?.SourceY ?? this.Source.CenterY;
                this.endX = attached?.TargetX ?? this.Target.CenterX;
                this.endY = attached?.TargetY ?? this.Target.CenterY;
                this.Dx = this.endX - this.x;
                this.Dy = this.endY - this.y;
                this.left = Math.Min(this.x, this.endX);
                this.right = Math.Max(this.x, this.endX);
                this.top = Math.Min(this.y, this.endY);
                this.bottom = Math.Max(this.y, this.endY);
            }

            public bool Crosses(Segment other)
            {
                return this.left <= other.right && other.left <= this.right && this.top <= other.bottom && other.top <= this.bottom
                    && (this.x, this.y) != (other.x, other.y) && (this.x, this.y) != (other.endX, other.endY)
                    && (this.endX, this.endY) != (other.x, other.y) && (this.endX, this.endY) != (other.endX, other.endY)
                    && this.Side(other.x, other.y) != this.Side(other.endX, other.endY)
                    && other.Side(this.x, this.y) != other.Side(this.endX, this.endY);
            }

            public bool PassesThrough(Node node)
            {
                // Separating axes: the two box axes and the segment normal.
                return node != this.Source && node != this.Target
                    && this.left < node.X + node.Width && node.X < this.right && this.top < node.Y + node.Height && node.Y < this.bottom
                    && Math.Abs((this.Dx * (node.CenterY - this.y)) - (this.Dy * (node.CenterX - this.x))) * 2
                        < (Math.Abs(this.Dx) * node.Height) + (Math.Abs(this.Dy) * node.Width);
            }

            private bool Side(double px, double py)
                => this.Dx * (py - this.y) > this.Dy * (px - this.x);
        }
    }
}
