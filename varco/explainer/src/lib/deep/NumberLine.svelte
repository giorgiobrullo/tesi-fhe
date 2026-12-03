<script lang="ts">
	// A number line 0..Q-1 with the codes of the messages and optional markers.
	let {
		Q = 64,
		x0 = 60,
		w = 680,
		y = 200,
		codes = [] as { v: number; label: string; tone: number }[],
		half = 0,
		hatchFrom = -1,
		markers = [] as { v: number; label: string; color: string; up?: boolean }[]
	}: {
		Q?: number; x0?: number; w?: number; y?: number;
		codes?: { v: number; label: string; tone: number }[];
		half?: number; hatchFrom?: number;
		markers?: { v: number; label: string; color: string; up?: boolean }[];
	} = $props();
	const X = (v: number) => x0 + (v / Q) * w;
</script>

<defs><pattern id="nl-h" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="var(--secondary)" stroke-opacity=".35" stroke-width="2" /></pattern></defs>
{#each codes as c (c.v)}
	<rect x={X(c.v - half)} y={y - 16} width={X(2 * half) - x0} height="32" fill="var(--m{c.tone})" opacity=".8" />
	<text x={X(c.v)} y={y + 40} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">{c.v}</text>
	<text x={X(c.v)} y={y + 58} text-anchor="middle" font-size="12" fill="var(--secondary)">{c.label}</text>
{/each}
{#if hatchFrom >= 0}<rect x={X(hatchFrom)} y={y - 16} width={X(Q) - X(hatchFrom)} height="32" fill="url(#nl-h)" />{/if}
<line x1={x0} y1={y} x2={x0 + w} y2={y} stroke="var(--secondary)" />
<text x={x0} y={y + 40} text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)">{codes.some((c) => c.v === 0) ? '' : '0'}</text>
<text x={x0 + w} y={y + 40} text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)">{Q}</text>
{#each markers as m (m.label)}
	<g class="anim" style="transform:translate({X(m.v)}px,{y}px)">
		<line x1="0" y1={m.up ? -16 : 16} x2="0" y2={m.up ? -46 : 46} stroke={m.color} stroke-width="2.5" />
		<circle cx="0" cy="0" r="6.5" fill={m.color} />
		<text x="0" y={m.up ? -54 : 66} text-anchor="middle" font-size="14" font-weight="600" class="mono" fill={m.color}>{m.label}</text>
	</g>
{/each}
