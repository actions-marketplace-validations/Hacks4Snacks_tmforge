namespace ThreatModelForge.Analysis
{
    /// <summary>
    /// The orientation of three points in 2D space.
    /// </summary>
    internal enum Orientation
    {
        /// <summary>
        /// The points are colinear.
        /// </summary>
        Colinear,

        /// <summary>
        /// The points are oriented clockwise.
        /// </summary>
        Clockwise,

        /// <summary>
        /// The points are oriented counter-clockwise.
        /// </summary>
        CounterClockwise,
    }
}
