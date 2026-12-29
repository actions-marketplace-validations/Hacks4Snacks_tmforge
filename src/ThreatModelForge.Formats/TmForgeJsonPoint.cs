namespace ThreatModelForge.Formats
{
    using System.Text.Json.Serialization;

    /// <summary>An integer point in diagram coordinates.</summary>
    public sealed class TmForgeJsonPoint
    {
        /// <summary>Gets the horizontal coordinate.</summary>
        [JsonRequired]
        public int X { get; init; }

        /// <summary>Gets the vertical coordinate.</summary>
        [JsonRequired]
        public int Y { get; init; }
    }
}
