/** A deterministic pseudo-random source (Park-Miller), so a property test replays the same inputs on every run. */
export function seededRandom(seed: number): () => number {
	let state = seed % 2_147_483_647;
	return () => {
		state = (state * 48271) % 2_147_483_647;
		return state / 2_147_483_647;
	};
}
