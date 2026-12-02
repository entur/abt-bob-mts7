package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card only signs when it is asked for exactly as many bytes as its signature has. To another Le, it says which Le to ask with (6Cxx).
 */

public class ExactLeInternalAuthenticate extends SigningInternalAuthenticate {

	public ExactLeInternalAuthenticate(Mts7CardResources resources) {
		super(resources);
	}

	@Override
	public byte[] command(byte[] command) {
		// 64 bytes for an EC key, and 256 for an RSA key, which a short Le asks for as 0
		int length = resources.isEc() ? 64 : 256;
		int le = command[command.length - 1] & 0xFF;
		if ((le == 0 ? 256 : le) != length) {
			return StatusWords.wrongLe(length);
		}
		return super.command(command);
	}
}
