package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Valid: the card only signs when it is asked for exactly as many bytes as its signature has. To another Le, it says which Le to ask with (6Cxx).
 */

public class ExactLeInternalAuthenticate extends SigningInternalAuthenticate {

	public ExactLeInternalAuthenticate(EmulatedMts7CardResources resources) {
		super(resources);
	}

	@Override
	public byte[] command(byte[] command) {
		// 256 bytes are asked for with a Le of 0
		int length = resources.getSignatureLength();
		int le = command[command.length - 1] & 0xFF;
		if ((le == 0 ? 256 : le) != length) {
			return StatusWords.wrongLe(length);
		}
		return super.command(command);
	}
}
