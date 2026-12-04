import { useId } from 'react';

/**
 * Decorative NEURAL SENTINEL brand illustration.
 * This is not an activity indicator and never reflects analysis state.
 */
export default function NeuralCore() {
  const id = useId().replace(/:/g, '');
  const core = `core-${id}`;
  const glow = `glow-${id}`;

  const nodes = [
    { x: 160, y: 38, delay: '0s' },
    { x: 268, y: 104, delay: '-1.4s' },
    { x: 268, y: 224, delay: '-2.8s' },
    { x: 160, y: 286, delay: '-4.2s' },
    { x: 52, y: 224, delay: '-5.6s' },
    { x: 52, y: 104, delay: '-7s' },
  ];

  return (
    <svg
      className="neural-core"
      viewBox="0 0 320 320"
      role="presentation"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <radialGradient id={core} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--cyan-bright)" stopOpacity="0.95" />
          <stop offset="45%" stopColor="var(--cyan)" stopOpacity="0.36" />
          <stop offset="100%" stopColor="var(--violet)" stopOpacity="0.04" />
        </radialGradient>
        <radialGradient id={glow} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--cyan)" stopOpacity="0.22" />
          <stop offset="100%" stopColor="var(--cyan)" stopOpacity="0" />
        </radialGradient>
      </defs>

      <circle cx="160" cy="160" r="132" fill={`url(#${glow})`} />

      <g className="neural-ring neural-ring--outer">
        <circle cx="160" cy="160" r="126" fill="none" stroke="var(--cyan-line)" strokeWidth="1" strokeDasharray="2 10" />
        <circle cx="160" cy="34" r="3" fill="var(--cyan)" />
      </g>

      <g className="neural-ring neural-ring--inner">
        <circle cx="160" cy="160" r="88" fill="none" stroke="var(--violet-line)" strokeWidth="1" strokeDasharray="12 8" />
        <circle cx="248" cy="160" r="2.5" fill="var(--violet)" />
      </g>

      <g className="neural-web">
        {nodes.map((node) => (
          <line key={`l-${node.x}-${node.y}`} x1="160" y1="160" x2={node.x} y2={node.y} stroke="var(--cyan-line)" strokeWidth="0.8" />
        ))}
        {nodes.map((node, index) => (
          <line
            key={`e-${node.x}-${node.y}`}
            x1={node.x}
            y1={node.y}
            x2={nodes[(index + 1) % nodes.length].x}
            y2={nodes[(index + 1) % nodes.length].y}
            stroke="var(--violet-line)"
            strokeWidth="0.6"
            strokeOpacity="0.7"
          />
        ))}
      </g>

      <circle cx="160" cy="160" r="46" fill={`url(#${core})`} />
      <circle className="neural-pulse" cx="160" cy="160" r="30" fill="none" stroke="var(--cyan)" strokeWidth="1" />
      <circle cx="160" cy="160" r="8" fill="var(--cyan-bright)" />

      {nodes.map((node) => (
        <circle
          key={`n-${node.x}-${node.y}`}
          className="neural-node"
          cx={node.x}
          cy={node.y}
          r="4"
          fill="var(--cyan-bright)"
          style={{ animationDelay: node.delay }}
        />
      ))}
    </svg>
  );
}
