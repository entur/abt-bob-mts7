package no.entur.abt.bob.mts7.simple.reader;

/**
 * The commands which {@linkplain Mts7ApduExchangesFactory} sends to a card, for others which send the same commands, such as the bulk factories of
 * simple-bulk-reader. INTERNAL AUTHENTICATE is not here, as it has a new challenge for each read (see
 * {@linkplain Mts7ApduExchangesFactory#createInternalAuthenticateCommand()}).
 * <p>
 * Each command is a new copy, as a command is handed to others once it is sent: the card which is read, and whoever gets the exchanges or an exception with it.
 * A change to one of them is then not a change to what is sent from then on.
 */

public final class Mts7ReaderCommands {

	// with Le, so that a card which can returns its File Management Data (MTS7 section 4.1.1)
	private static final byte[] SELECT_APPLICATION = new byte[] { 0x00, (byte) 0xA4, 0x04, 0x00, 0x06, (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x00 };
	// GET DATA of the application-related data (6E), for a card whose select application response does not have it (MTS7 section 4.1.1)
	private static final byte[] GET_APPLICATION_RELATED_DATA = new byte[] { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };

	// Extended length support is optional for the PICC (MTS7 section 3.1.4), and for the reader, so GET NEXT DATA has a short Le (0x00, i.e. up to 256 bytes),
	// relying on response chaining (MTS7 section 2.1), unless both say that they support it. A PICC which says so, but does not, rejects a command with an
	// extended Le with 6700 (wrong length). Then the command is repeated with a short Le.
	private static final byte[] GET_NEXT_DATA_EXTENDED_LENGTH = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
	private static final byte[] GET_NEXT_DATA_SHORT_LENGTH = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00 };
	private static final byte[] GET_RESPONSE_EXTENDED_LENGTH = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00 };
	private static final byte[] GET_RESPONSE_SHORT_LENGTH = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00 };

	private Mts7ReaderCommands() {
	}

	/**
	 * @return SELECT of the application by its identifier, with a short Le of 00 for its File Management Data (a new copy)
	 */

	public static byte[] selectApplication() {
		return SELECT_APPLICATION.clone();
	}

	/**
	 * @return GET DATA of the application-related data (6E), with a short Le of 00 (a new copy)
	 */

	public static byte[] getApplicationRelatedData() {
		return GET_APPLICATION_RELATED_DATA.clone();
	}

	/**
	 * @param extendedLength true for an extended Le of 0000, false for a short Le of 00
	 * @return GET NEXT DATA of the MTB (7F21) (a new copy)
	 */

	public static byte[] getNextData(boolean extendedLength) {
		if (extendedLength) {
			return GET_NEXT_DATA_EXTENDED_LENGTH.clone();
		}
		return GET_NEXT_DATA_SHORT_LENGTH.clone();
	}

	/**
	 * @param extendedLength true for an extended Le of 0000, false for a short Le of 00
	 * @return GET RESPONSE (a new copy)
	 */

	public static byte[] getResponse(boolean extendedLength) {
		if (extendedLength) {
			return GET_RESPONSE_EXTENDED_LENGTH.clone();
		}
		return GET_RESPONSE_SHORT_LENGTH.clone();
	}
}
