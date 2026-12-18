package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * A command in a bulk message (see {@linkplain Mts7BulkExchange}): the command APDU, and optionally which status words of the response to it let the
 * instructions after it be sent.
 * <p>
 * A status word is accepted as a pattern of four hex digits, in which an <code>X</code> stands for any digit: <code>9000</code> is success, and
 * <code>61XX</code> is that the card has more data (response chaining). An instruction without patterns accepts any status word.
 * <p>
 * Instances are immutable, and so are the lists and arrays which they hand out (copies).
 */

public final class Mts7BulkInstruction {

	private static final int STATUS_WORD_PATTERN_LENGTH = 4;

	/**
	 * @param command the command APDU, as the card is sent it
	 * @param accept  the status words which let the instructions after this one be sent (see the class comment), none for any
	 * @return the instruction
	 * @throws IllegalArgumentException if the command is shorter than a header, or a pattern is not four hex digits or <code>X</code>
	 */

	public static Mts7BulkInstruction of(byte[] command, String... accept) {
		return new Mts7BulkInstruction(command, Arrays.asList(accept));
	}

	private final byte[] command;
	private final List<String> accept;

	/**
	 * @param command the command APDU, as the card is sent it
	 * @param accept  the status words which let the instructions after this one be sent (see the class comment), empty for any
	 * @throws IllegalArgumentException if the command is shorter than a header (4 bytes), or a pattern is not four hex digits or <code>X</code>
	 */

	public Mts7BulkInstruction(byte[] command, List<String> accept) {
		if (command == null || command.length < 4) {
			throw new IllegalArgumentException("Expected a command APDU of at least a header (4 bytes)");
		}
		List<String> patterns = new ArrayList<>(accept.size());
		for (String pattern : accept) {
			patterns.add(normalize(pattern));
		}
		this.command = command.clone();
		this.accept = Collections.unmodifiableList(patterns);
	}

	private static String normalize(String pattern) {
		if (pattern == null || pattern.length() != STATUS_WORD_PATTERN_LENGTH) {
			throw new IllegalArgumentException("Expected a status word pattern of four hex digits or X, got " + pattern);
		}
		String upperCase = pattern.toUpperCase(Locale.ROOT);
		for (int i = 0; i < upperCase.length(); i++) {
			char c = upperCase.charAt(i);
			if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || c == 'X')) {
				throw new IllegalArgumentException("Expected a status word pattern of four hex digits or X, got " + pattern);
			}
		}
		return upperCase;
	}

	/**
	 * @return the command APDU (a copy)
	 */

	public byte[] getCommand() {
		return command.clone();
	}

	/**
	 * @return the patterns of the status words which let the instructions after this one be sent, upper case; empty if any status word does
	 */

	public List<String> getAccept() {
		return accept;
	}

	/**
	 * Whether a response lets the instructions after this one be sent.
	 *
	 * @param response the response of the card, with its status word
	 * @return true if this instruction has no patterns, or the status word matches one of them; false if it does not, or if there is no status word (a
	 *         response shorter than two bytes)
	 */

	public boolean isAccepted(byte[] response) {
		if (accept.isEmpty()) {
			return true;
		}
		if (response == null || response.length < 2) {
			return false;
		}
		String statusWord = ByteArrayHexStringConverter.toHexString(new byte[] { response[response.length - 2], response[response.length - 1] });
		for (String pattern : accept) {
			if (matches(pattern, statusWord)) {
				return true;
			}
		}
		return false;
	}

	private static boolean matches(String pattern, String statusWord) {
		for (int i = 0; i < STATUS_WORD_PATTERN_LENGTH; i++) {
			if (pattern.charAt(i) != 'X' && pattern.charAt(i) != statusWord.charAt(i)) {
				return false;
			}
		}
		return true;
	}

	@Override
	public int hashCode() {
		return 31 * Arrays.hashCode(command) + accept.hashCode();
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof Mts7BulkInstruction)) {
			return false;
		}
		Mts7BulkInstruction other = (Mts7BulkInstruction) obj;
		return Arrays.equals(command, other.command) && accept.equals(other.accept);
	}

	@Override
	public String toString() {
		return ByteArrayHexStringConverter.toHexString(command) + (accept.isEmpty() ? "" : " accept " + accept);
	}
}
