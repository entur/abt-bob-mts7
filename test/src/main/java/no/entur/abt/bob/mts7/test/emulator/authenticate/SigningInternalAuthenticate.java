package no.entur.abt.bob.mts7.test.emulator.authenticate;

import java.security.PrivateKey;
import java.util.Arrays;

import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;

/**
 * Valid: the card signs the challenge with its private key. MTS7 section 4.1.4: the challenge is signed as it is, without hashing it, and the signature of an
 * EC key is r and s concatenated.
 */

public class SigningInternalAuthenticate implements InternalAuthenticate {

	private static final int CHALLENGE_OFFSET = 5;

	protected final EmulatedCard card;
	private final PrivateKey privateKey;

	public SigningInternalAuthenticate(EmulatedCard card) {
		this(card, card.getPrivateKey());
	}

	/**
	 * @param card       the card
	 * @param privateKey the key to sign with, of the same type as the key pair of the card
	 */

	protected SigningInternalAuthenticate(EmulatedCard card, PrivateKey privateKey) {
		this.card = card;
		this.privateKey = privateKey;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(sign(command));
	}

	protected byte[] sign(byte[] command) {
		int from = Math.min(CHALLENGE_OFFSET, command.length);
		int length = command.length > 4 ? Math.min(command[4] & 0xFF, command.length - from) : 0;
		byte[] challenge = Arrays.copyOfRange(command, from, from + length);

		card.countSignature();
		return TestIssuer.sign(card.isEc() ? "NONEwithECDSA" : "NONEwithRSA", privateKey, challenge);
	}
}
