namespace ThreatModelForge.Formats
{
    using System.Collections.Generic;
    using System.Text.Json.Serialization;

    /// <summary>
    /// A directed data flow between two elements in a <see cref="TmForgeJsonModel"/>.
    /// </summary>
    public sealed class TmForgeJsonFlow
    {
        /// <summary>Gets the client-assigned flow identifier.</summary>
        public string Id { get; init; } = string.Empty;

        /// <summary>Gets the source element identifier.</summary>
        public string Source { get; init; } = string.Empty;

        /// <summary>Gets the target element identifier.</summary>
        public string Target { get; init; } = string.Empty;

        /// <summary>Gets the display name / label.</summary>
        public string Name { get; init; } = string.Empty;

        /// <summary>Gets the authored curve midpoint relative to the straight midpoint; omission uses automatic routing.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public TmForgeJsonPoint? BendOffset { get; init; }

        /// <summary>Gets the ordered interior corners of a manually routed connector in page coordinates.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<TmForgeJsonPoint>? Waypoints { get; init; }

        /// <summary>Gets the engine custom properties (for example, <c>Protocol</c>, <c>DataType</c>) attached to the flow.</summary>
        public IReadOnlyDictionary<string, string> Properties { get; init; } = new Dictionary<string, string>();
    }
}
