package no.entur.abt.bob.mts7.reader;

import java.io.ByteArrayOutputStream;

import no.entur.abt.bob.mts7.test.record.CardRecording;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;

/**
 * The MTB of a recorded card, as the card sent it: in one response, or in parts, where the card says that there is more (61xx) and the reader asks for the
 * rest with GET RESPONSE. A recording made with <code>javax.smartcardio</code> as it is has the parts as one response, as it gets the rest itself (see
 * {@linkplain no.entur.abt.bob.mts7.test.ExternalReaderCardFactory}); for that one the first response is all of it.
 */

final class RecordedMobileTicketBundle {

	private static final int GET_DATA = 0xCA;
	private static final int GET_NEXT_DATA = 0xCC;
	private static final int GET_RESPONSE = 0xC0;

	private RecordedMobileTicketBundle() {
	}

	/**
	 * @param recording the recording of a card which was read as MTS7 says
	 * @return the MTB which the card returned to the last GET NEXT DATA or GET DATA of the MTB which it did not reject, with the parts which it returned to
	 *         GET RESPONSE, without the status words
	 */

	static byte[] of(CardRecording recording) {
		ByteArrayOutputStream mtb = null;
		boolean more = false;

		for (TransceiveInvocation invocation : recording.getTransceiveInvocations()) {
			byte[] command = invocation.getCommand();
			byte[] response = invocation.getResponse();
			int ins = command[1] & 0xFF;

			boolean start = (ins == GET_NEXT_DATA || (ins == GET_DATA && command[2] == 0x7F && command[3] == 0x21)) && isSuccessOrMore(response);
			boolean part = ins == GET_RESPONSE && more && isSuccessOrMore(response);

			if (start) {
				mtb = new ByteArrayOutputStream();
			}
			if (start || part) {
				mtb.write(response, 0, response.length - 2);
				more = response[response.length - 2] == 0x61;
			} else {
				// another command: what was left of the response to the last is gone, and a command which the card rejected has not started the MTB
				more = false;
			}
		}
		if (mtb == null) {
			throw new IllegalArgumentException("No MTB in the recording");
		}
		return mtb.toByteArray();
	}

	private static boolean isSuccessOrMore(byte[] response) {
		if (response.length < 2) {
			return false;
		}
		int sw1 = response[response.length - 2] & 0xFF;
		int sw2 = response[response.length - 1] & 0xFF;
		return (sw1 == 0x90 && sw2 == 0x00) || sw1 == 0x61;
	}
}
