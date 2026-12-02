package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Replay: the card answers every challenge with the signature of the first challenge which it got, as from someone who listened to the card being read.
 */

public class ReplayedInternalAuthenticate extends SigningInternalAuthenticate {

	private byte[] first;

	public ReplayedInternalAuthenticate(Mts7CardResources resources) {
		super(resources);
	}

	@Override
	public byte[] command(byte[] command) {
		if (first == null) {
			first = sign(command);
		}
		return StatusWords.success(first);
	}
}
