package no.entur.abt.bob.mts7.test.apdu;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;

/**
 * Builders of the commands which a reader sends to an MTS7 card, for tests which need such a command, or one which a reader should not send, without writing it
 * out as hex. Each is a {@linkplain CommandAPDU#newBuilder(int, int, int, int) builder of CommandAPDU} with the header of the command.
 */

public final class Mts7Commands {

	/**
	 * @param applicationIdentifier the application identifier, or the first part of it
	 * @return a builder of SELECT by application identifier (00 A4 04 00), with Ne 0
	 */

	public static CommandAPDU.Builder newSelectBuilder(byte[] applicationIdentifier) {
		return CommandAPDU.newBuilder(0x00, 0xA4, 0x04, 0x00).withData(applicationIdentifier);
	}

	/**
	 * @param tag the tag of the data object, of one or two bytes, for example 0x7F21 or 0x6E
	 * @return a builder of GET DATA (00 CA) of the data object, with Ne 0
	 */

	public static CommandAPDU.Builder newGetDataBuilder(int tag) {
		return CommandAPDU.newBuilder(0x00, 0xCA, tag >>> 8, tag & 0xFF);
	}

	/**
	 * @param tag the tag of the data object, of one or two bytes, for example 0x7F21
	 * @return a builder of GET NEXT DATA (00 CC) of the data object, with Ne 0
	 */

	public static CommandAPDU.Builder newGetNextDataBuilder(int tag) {
		return CommandAPDU.newBuilder(0x00, 0xCC, tag >>> 8, tag & 0xFF);
	}

	/**
	 * @return a builder of GET RESPONSE (00 C0 00 00), with Ne 0
	 */

	public static CommandAPDU.Builder newGetResponseBuilder() {
		return CommandAPDU.newBuilder(0x00, 0xC0, 0x00, 0x00);
	}

	/**
	 * @param challenge the challenge, which MTS7 says is 32 bytes
	 * @return a builder of INTERNAL AUTHENTICATE (00 88 00 00) with the challenge, with Ne 0
	 */

	public static CommandAPDU.Builder newInternalAuthenticateBuilder(byte[] challenge) {
		return CommandAPDU.newBuilder(0x00, 0x88, 0x00, 0x00).withData(challenge);
	}

	private Mts7Commands() {
	}
}
