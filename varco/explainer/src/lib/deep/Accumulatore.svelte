<script lang="ts">
	import { fade } from 'svelte/transition';
	import Wheel, { type Coef } from '../Wheel.svelte';
	import BootSteps from './BootSteps.svelte';
	let { step }: { step: number } = $props();
	const TV: Coef[] = [0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3]
		.map((m) => ({ label: `f(${m})`, tone: m }) as Coef)
		.concat([{ label: '−f(0)', tone: 0 }, { label: '−f(0)', tone: 0 }]);
	const hatch = (a: number) => a >= 14 && a <= 29;
	// main wheel: each CMux first shows its two branches, then the chosen one replaces the accumulator
	let exp = $state(0);
	let chosen = $state(-1);
	$effect(() => {
		const ts: ReturnType<typeof setTimeout>[] = [];
		chosen = -1;
		if (step === 0) exp = 0;
		else if (step === 1) exp = -14;
		else if (step === 2) { exp = -14; ts.push(setTimeout(() => (chosen = 1), 1300), setTimeout(() => (exp = -9), 1900)); }
		else if (step === 3) { exp = -9; ts.push(setTimeout(() => (chosen = 0), 1300)); }
		else exp = -9;
		return () => ts.forEach(clearTimeout);
	});
	const branch = $derived(step === 2 ? { ak: 5, bit: 1, sub: '₁', base: -14 } : step === 3 ? { ak: 3, bit: 0, sub: '₂', base: -9 } : null);
	const title = $derived(['la ruota parte dalla tabella', 'giro pubblico di −14', 'CMux con il bit s₁', 'CMux con il bit s₂', 'coefficiente 0 = f(2)'][step]);
</script>

<svg viewBox="0 0 880 560">
	<g transform="translate(20 50)"><Wheel coeffs={TV} {exp} {hatch} /></g>
	<BootSteps x={125} y={512} active={step === 4 ? 2 : 1} />
	<text x="220" y="242" text-anchor="middle" font-size="12" fill="var(--secondary)">esponente</text>
	<text x="220" y="272" text-anchor="middle" font-size="26" font-weight="600" class="mono" fill="var(--text)">{exp}</text>
	<g transform="translate(470 70)">
		<text x="0" y="0" font-size="19" font-weight="600" fill="var(--text)">{title}</text>
		{#if branch}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			{#each [0, 1] as k (k)}
				{@const on = chosen === k}
				{@const off = chosen >= 0 && chosen !== k}
				<g class="anim" style="opacity:{off ? 0.25 : 1};transform:translate({k * 200}px,30px)">
					<rect width="180" height="196" rx="14" fill="var(--panel)" stroke={on ? 'var(--accent)' : 'var(--line)'} stroke-width={on ? 2.5 : 1} />
					<g transform="translate(-110 -104)">
						<Wheel coeffs={TV} exp={branch.base + (k ? branch.ak : 0)} {hatch} cx={200} cy={200} r1={60} r0={40} showNums={false} pointer={false} bare />
					</g>
					<polygon points="90,34 83,22 97,22" fill="var(--accent)" />
					<text x="90" y="170" text-anchor="middle" font-size="16" fill="var(--text)">{k ? 'C₁ = ruota girata' : 'C₀ = ruota ferma'}</text>
					<text x="90" y="190" text-anchor="middle" font-size="14" fill="var(--secondary)">{k ? `di ã = ${branch.ak} caselle` : 'nessun giro'}</text>
				</g>
			{/each}
			<text x="0" y="262" font-size="18" class="mono" fill="var(--text)">C₀ + s{branch.sub} · (C₁ − C₀)</text>
			<text x="0" y="292" font-size="16" fill="var(--accent)" font-weight="600" class="anim" style="opacity:{chosen >= 0 ? 1 : 0}">s{branch.sub} = {branch.bit}: resta C{branch.bit ? '₁' : '₀'}</text>
		</g>
		{:else if step === 1}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="44" font-size="17" fill="var(--secondary)">mancano ã₁s₁ + ã₂s₂ posizioni</text>
		</g>
		{:else if step === 4}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="44" font-size="18" class="mono" fill="var(--text)">−14 + 5·1 + 3·0 = −9</text>
			<text x="0" y="74" font-size="17" fill="var(--secondary)">la posizione 9 è sotto la freccia</text>
		</g>
		{:else}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="44" font-size="17" fill="var(--secondary)">16 coefficienti, 32 posizioni</text>
			<text x="0" y="70" font-size="17" fill="var(--secondary)">metà riflessa: valori con il segno cambiato</text>
		</g>
		{/if}
	</g>
</svg>
