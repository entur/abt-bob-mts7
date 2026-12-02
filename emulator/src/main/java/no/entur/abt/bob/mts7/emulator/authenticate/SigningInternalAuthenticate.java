package no.entur.abt.bob.mts7.emulator.authenticate;

import java.security.PrivateKey;
import java.util.Arrays;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.StatusWords;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * Valid: the card signs the challenge with its private key. MTS7 section 4.1.4: the challenge is signed as it is, without hashing it, and the signature of an
 * EC key is r and s concatenated.
 */

public class SigningInternalAuthenticate implements InternalAuthenticate {

	private static final int CHALLENGE_OFFSET = 5;

	protected final EmulatedMts7CardResources resources;
	private final PrivateKey privateKey;

	public SigningInternalAuthenticate(EmulatedMts7CardResources resources) {
		this(resources, resources.getPrivateKey());
	}

	/**
	 * @param resources  the resources of the card
	 * @param privateKey the key to sign with, of the same type as the key pair of the card
	 */

	protected SigningInternalAuthenticate(EmulatedMts7CardResources resources, PrivateKey privateKey) {
		this.resources = resources;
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

		resources.countSignature();
		return EmulatedMts7CardIssuer.sign(resources.isEc() ? "NONEwithECDSA" : "NONEwithRSA", privateKey, challenge, resources.getRandom());
	}
}
