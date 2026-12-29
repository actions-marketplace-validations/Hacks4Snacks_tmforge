namespace ThreatModelForge.Engine
{
    using System.Collections.Generic;
    using System.ComponentModel.DataAnnotations;
    using System.Text.Json.Serialization;

    /// <summary>
    /// A data flow between two elements.
    /// </summary>
    public sealed class TmForgeFlowDto
    {
        /// <summary>Gets the client-assigned flow identifier.</summary>
        public string Id { get; init; } = string.Empty;

        /// <summary>Gets the source element identifier.</summary>
        public string Source { get; init; } = string.Empty;

        /// <summary>Gets the target element identifier.</summary>
        public string Target { get; init; } = string.Empty;

        /// <summary>Gets the flow label.</summary>
        public string? Name { get; init; }

        /// <summary>Gets the saved canvas label offset.</summary>
        [JsonPropertyName("labelOffset")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public TmForgePointDto? LabelOffset { get; init; }

        /// <summary>Gets a value indicating whether Tidy may recalculate the saved label offset.</summary>
        [JsonPropertyName("autoLabelOffset")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool AutoLabelOffset { get; init; }

        /// <summary>Gets the manual curve-midpoint displacement relative to the endpoints' midpoint. Zero is explicitly straight.</summary>
        [JsonPropertyName("bendOffset")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public TmForgePointDto? BendOffset { get; init; }

        /// <summary>Gets the ordered interior corners of a manually routed connector in page coordinates.</summary>
        [MaxLength(64)]
        [JsonPropertyName("waypoints")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<TmForgePointDto>? Waypoints { get; init; }

        /// <summary>Gets the manual label leader attachment as a fraction of the routed path from source to target.</summary>
        [Range(0.0, 1.0)]
        [JsonPropertyName("labelAnchor")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public double? LabelAnchor { get; init; }

        /// <summary>Gets the canvas source port.</summary>
        [JsonPropertyName("sourceHandle")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SourceHandle { get; init; }

        /// <summary>Gets the canvas target port.</summary>
        [JsonPropertyName("targetHandle")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? TargetHandle { get; init; }

        /// <summary>Gets the engine custom properties (for example, <c>Protocol</c>, <c>DataType</c>) attached to the flow.</summary>
        public IReadOnlyDictionary<string, string> Properties { get; init; } = new Dictionary<string, string>();
    }
}
