<script lang="ts">
	import { fade } from 'svelte/transition';
	import Wheel, { type Coef } from '../Wheel.svelte';
	let { step }: { step: number } = $props();
	const win = [9, 10, 11, 12, 13, 14, 15];
	const ACC: Coef[] = Array.from({ length: 16 }, (_, i) => (win.includes(i) ? { label: '4', tone: 2 } : { label: '0', tone: null }));
	const beta = $derived(step === 3 ? 1 : 0);
	const ctrl = $derived(step >= 2 ? (beta ? 12 : 4) : 0);
	const read = $derived(win.includes(ctrl) ? 4 : 0);
</script>

<svg viewBox="0 0 880 520">
	<g transform="translate(20 50)"><Wheel coeffs={step >= 1 ? ACC : ACC.map(() => ({ label: '', tone: null }))} exp={-ctrl} windowAddrs={step >= 1 ? win : []} /></g>
	<text x="220" y="242" text-anchor="middle" font-size="12" fill="var(--secondary)">controllo</text>
	<text x="220" y="272" text-anchor="middle" font-size="26" font-weight="600" class="mono" fill="var(--text)">{step >= 2 ? ctrl : ''}</text>
	<g transform="translate(470 80)" font-size="17">
		<text x="0" y="0" font-size="20" class="mono" fill="var(--text)">ℓ + β · (r − ℓ)</text>
		<text x="0" y="34" fill="var(--secondary)">ℓ = 5, r = 9, r − ℓ = 4</text>
		{#if step >= 1}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="78" class="mono" fill="var(--text)">ACC = (r − ℓ) · W(X)</text>
			<text x="0" y="106" fill="var(--secondary)">4 nella finestra W, 0 altrove</text>
		</g>
		{/if}
		{#if step >= 2}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="176" class="mono" fill="var(--text)">β = {beta} → controllo all'indirizzo {ctrl}</text>
			<text x="0" y="202" fill="var(--secondary)">{beta ? 'dentro la finestra: si legge 4' : 'fuori dalla finestra: si legge 0'}</text>
			<text x="0" y="244" font-size="22" font-weight="700" class="mono" fill="var(--accent)">5 + {read} = {5 + read}</text>
			<text x="0" y="274" fill="var(--secondary)">{beta ? 'avrebbe vinto il destro' : 'vince il sinistro'}; il server non lo sa</text>
			<text x="0" y="316" font-size="15" fill="var(--secondary)">nel prototipo: controllo a 512 o 1.536</text>
			<text x="0" y="338" font-size="15" fill="var(--secondary)">su 4.096, finestra di raggio 127</text>
		</g>
		{/if}
	</g>
</svg>
