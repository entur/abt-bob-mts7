package no.entur.abt.bob.mts7.emulator;

import java.io.ByteArrayOutputStream;

/**
 * Builds a command APDU (ISO/IEC 7816-4 section 5.1) from its header, its data and its Le, with the Lc worked out from the data and the lengths encoded
 * short or extended. For a test which needs a command which a reader sends, or one which it should not send, without writing it out as hex. The command is
 * always well-formed; for one which is not, for example one whose Lc does not match its data, write out the bytes.
 * <p>
 * There are starting points for the commands of MTS7: {@linkplain #select(byte[])}, {@linkplain #getData(int)}, {@linkplain #getNextData(int)},
 * {@linkplain #getResponse()} and {@linkplain #internalAuthenticate(byte[])}.
 */

public class CommandApduBuilder {

	/**
	 * @param applicationIdentifier the application identifier, or the first part of it
	 * @return a builder of SELECT by application identifier (00 A4 04 00), without Le
	 */

	public static CommandApduBuilder select(byte[] applicationIdentifier) {
		return new CommandApduBuilder(0x00, 0xA4, 0x04, 0x00).withData(applicationIdentifier);
	}

	/**
	 * @param tag the tag of the data object, of one or two bytes, for example 0x7F21 or 0x6E
	 * @return a builder of GET DATA (00 CA) of the data object, without Le
	 */

	public static CommandApduBuilder getData(int tag) {
		return new CommandApduBuilder(0x00, 0xCA, tag >>> 8, tag & 0xFF);
	}

	/**
	 * @param tag the tag of the data object, of one or two bytes, for example 0x7F21
	 * @return a builder of GET NEXT DATA (00 CC) of the data object, without Le
	 */

	public static CommandApduBuilder getNextData(int tag) {
		return new CommandApduBuilder(0x00, 0xCC, tag >>> 8, tag & 0xFF);
	}

	/**
	 * @return a builder of GET RESPONSE (00 C0 00 00), without Le
	 */

	public static CommandApduBuilder getResponse() {
		return new CommandApduBuilder(0x00, 0xC0, 0x00, 0x00);
	}

	/**
	 * @param challenge the challenge, which MTS7 says is 32 bytes
	 * @return a builder of INTERNAL AUTHENTICATE (00 88 00 00) with the challenge, without Le
	 */

	public static CommandApduBuilder internalAuthenticate(byte[] challenge) {
		return new CommandApduBuilder(0x00, 0x88, 0x00, 0x00).withData(challenge);
	}

	private final int cla;
	private final int ins;
	private final int p1;
	private final int p2;

	private byte[] data = new byte[0];
	private Integer le;
	private boolean extendedLength;

	/**
	 * @param cla the class byte
	 * @param ins the instruction byte
	 * @param p1 the first parameter byte
	 * @param p2 the second parameter byte
	 */

	public CommandApduBuilder(int cla, int ins, int p1, int p2) {
		this.cla = cla;
		this.ins = ins;
		this.p1 = p1;
		this.p2 = p2;
	}

	/**
	 * @param data the data of the command, whose length is the Lc. The command has no Lc if the data is empty, as it is when it is not given.
	 * @return this builder
	 */

	public CommandApduBuilder withData(byte[] data) {
		this.data = data.clone();
		return this;
	}

	/**
	 * The Le, as it is encoded: one byte, or two with {@linkplain #withExtendedLength()}. Zero asks for as much as there can be: 0x00 for up to 256 bytes,
	 * and 0x0000 for up to 65536.
	 *
	 * @param le the Le
	 * @return this builder
	 */

	public CommandApduBuilder withLe(int le) {
		this.le = le;
		return this;
	}

	/**
	 * The Lc and the Le are of extended length: the Lc is 00 and two bytes, and the Le is two bytes, after a 00 if there is no Lc.
	 *
	 * @return this builder
	 */

	public CommandApduBuilder withExtendedLength() {
		this.extendedLength = true;
		return this;
	}

	/**
	 * @return the command APDU
	 */

	public byte[] build() {
		int maximum = extendedLength ? 0xFFFF : 0xFF;
		if (data.length > maximum) {
			throw new IllegalStateException("Expected at most " + maximum + " bytes of data, not " + data.length);
		}
		if (le != null && (le < 0 || le > maximum)) {
			throw new IllegalStateException("Expected an Le of at most " + maximum + ", not " + le);
		}

		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(cla);
		out.write(ins);
		out.write(p1);
		out.write(p2);
		if (data.length > 0) {
			if (extendedLength) {
				out.write(0x00);
				out.write(data.length >>> 8);
			}
			out.write(data.length);
			out.write(data, 0, data.length);
		}
		if (le != null) {
			if (extendedLength) {
				if (data.length == 0) {
					out.write(0x00);
				}
				out.write(le >>> 8);
			}
			out.write(le);
		}
		return out.toByteArray();
	}
}
