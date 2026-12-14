package no.entur.abt.bob.mts7.simple.reader;

import java.io.IOException;

/**
 * Sends commands to a card. Whether the reader (the phone, the card reader and its driver) supports extended length is up to the platform, so an exchange
 * says so: by default it does not, and the card is read with short length only, which every card supports. See {@linkplain #isExtendedLengthSupported()}.
 */

@FunctionalInterface
public interface Mts7Exchange {

	/**
	 * An exchange which sends commands with another exchange, and says whether extended length is supported: for one which is a lambda or a method reference.
	 * On Android:
	 *
	 * <pre>
	 * Mts7Exchange exchange = Mts7Exchange.withExtendedLength(isoDep::transceive, isoDep.isExtendedLengthApduSupported());
	 * </pre>
	 *
	 * @param exchange       sends the commands
	 * @param extendedLength whether the reader supports extended length (see {@linkplain #isExtendedLengthSupported()})
	 * @return the exchange
	 */

	static Mts7Exchange withExtendedLength(Mts7Exchange exchange, boolean extendedLength) {
		return new Mts7Exchange() {

			@Override
			public byte[] transceive(byte[] data) throws IOException {
				return exchange.transceive(data);
			}

			@Override
			public boolean isExtendedLengthSupported() {
				return extendedLength;
			}
		};
	}

	/**
	 * Send a command to the card.
	 *
	 * @param data the command
	 * @return the response as the card sent it, with the status word; a response which is shorter than that is blamed on the card
	 * @throws IOException if the card cannot be reached
	 */

	byte[] transceive(byte[] data) throws IOException;

	/**
	 * Whether the reader supports extended length: it can send a command with an extended Le, and get a response with more than 256 bytes of data (on
	 * Android, <code>IsoDep.isExtendedLengthApduSupported()</code>). A reader which does not may fail to get such a response, which is then not the card's
	 * fault, so the card is only asked for its MTB with an extended Le if the reader supports it, and the card says that it returns longer responses (see
	 * <code>docs/READER_COMMANDS.md</code>). Otherwise it is asked with a short Le, and returns the rest with response chaining, which every card supports.
	 *
	 * @return true if the reader supports extended length; by default false
	 */

	default boolean isExtendedLengthSupported() {
		return false;
	}

}
