package no.entur.abt.bob.mts7.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

public class ResponseApduStatusCodesTest {

	private static String code(int sw1, int sw2) {
		return ResponseApduStatusCodes.getResponseCode(new byte[] { (byte) sw1, (byte) sw2 });
	}

	@Test
	public void testResponseApduStatusCodes() {
		String value = ResponseApduStatusCodes.getResponseCode(new byte[] { (byte) 0x90, 0x00 });
		assertEquals("Command correct.", value);
	}

	@Test
	public void testStatusIsTakenFromTheEndOfTheResponse() {
		assertEquals("File or application not found", ResponseApduStatusCodes.getResponseCode(new byte[] { 0x01, 0x02, 0x03, (byte) 0x6A, (byte) 0x82 }));
	}

	@Test
	public void testExactCodes() {
		assertEquals("Wrong length (Lc or Le)", code(0x67, 0x00));
		assertEquals("File or application not found", code(0x6A, 0x82));
		assertEquals("Referenced data not found", code(0x6A, 0x88));
		assertEquals("Incorrect parameters in data field", code(0x6A, 0x80));
		assertEquals("Last command of a chain expected", code(0x68, 0x83));
		assertEquals("Security status not satisfied (Secure Messaging incorrect)", code(0x69, 0x82));
		assertEquals("INS not supported", code(0x6D, 0x00));
		assertEquals("CLA not supported", code(0x6E, 0x00));
	}

	@Test
	public void testSecureMessagingCodes() {
		// as listed in MTS7 table 7
		assertEquals("Secure Messaging DOs incorrect", code(0x62, 0x88));
	}

	@Test
	public void testSecureMessagingCodesAsInIso7816() {
		// MTS7 table 7 has these two among the errors of 69xx, between 69 85 and 6A 80, as 62 87 and 62 88, where ISO/IEC 7816-4 has them as 69 87 and
		// 69 88, which is what a card answers. Both are known.
		//
		// Checked against the status bytes of the OpenPGP card specification 3.4.1 (section 7.9), a card application on ISO/IEC 7816-4 whose table
		// MTS7 table 7 follows closely, in its rows and in its wording: "69 87 Expected secure messaging DOs missing (e. g. SM-key)" and "69 88 SM data
		// objects incorrect (e. g. wrong TLV-structure in command data)". It has no 62 87 or 62 88.
		assertEquals("Expected Secure Messaging DOs missing (keys, etc)", code(0x69, 0x87));
		assertEquals("Secure Messaging DOs incorrect", code(0x69, 0x88));
	}

	@Test
	public void testDescriptionWithComma() {
		// the whole description, also after its comma
		assertEquals("Expected Secure Messaging DOs missing (keys, etc)", code(0x62, 0x87));
	}

	@Test
	public void testAnySw2() {
		// 61xx: SW2 is the number of bytes still available
		assertEquals("Command correct. SW2 encodes the number of bytes still available in response.", code(0x61, 0x00));
		assertEquals("Command correct. SW2 encodes the number of bytes still available in response.", code(0x61, 0x05));
		assertEquals("Command correct. SW2 encodes the number of bytes still available in response.", code(0x61, 0xFF));
	}

	@Test
	public void testUnknownCodesDoNotMatchSimilarCodes() {
		// 90 AF (additional frame) and 91 00 are not 90 00
		assertNull(code(0x90, 0xAF));
		assertNull(code(0x91, 0x00));
		// 6A 83 is neither 68 83 nor 6A 80 / 6A 82 / 6A 84 / 6A 88
		assertNull(code(0x6A, 0x83));
		assertNull(code(0x6A, 0x99));
		// 6F 00 is not 67 00
		assertNull(code(0x6F, 0x00));
		assertNull(code(0x00, 0x00));
		assertNull(code(0xFF, 0xFF));
	}

	@Test
	public void testResponseTooShort() {
		assertNull(ResponseApduStatusCodes.getResponseCode(new byte[0]));
		assertNull(ResponseApduStatusCodes.getResponseCode(new byte[] { (byte) 0x90 }));
		assertNull(ResponseApduStatusCodes.getResponseCode(null));
	}
}
