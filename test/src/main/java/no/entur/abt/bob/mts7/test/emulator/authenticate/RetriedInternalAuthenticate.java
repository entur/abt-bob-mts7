package no.entur.abt.bob.mts7.test.emulator.authenticate;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;
import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;

/**
 * Not a sabotage: the card asks for the Le of its signature to the first command, and then signs as a valid card does.
 */

public class RetriedInternalAuthenticate extends ScriptedCommandHandler implements InternalAuthenticate {

	/**
	 * @param valid           what the card does when it is asked again
	 * @param signatureLength the length of the signature of the card, which is the Le that it asks for: 64 bytes for an EC key, and 256 for an RSA key
	 */

	public RetriedInternalAuthenticate(CardCommandHandler valid, int signatureLength) {
		// a Le of 256 is 00
		super(valid, responses(StatusWords.wrongLe(signatureLength), VALID), null);
	}
}
