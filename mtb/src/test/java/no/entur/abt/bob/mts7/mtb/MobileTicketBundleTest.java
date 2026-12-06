package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

public class MobileTicketBundleTest {

	@Test
	public void testToStringWithoutSignedElementsOrSignature() {
		MobileTicketBundle bundle = new MobileTicketBundle(null, null, null, null);

		assertEquals("MobileTicketBundle [majorVersion=null, signedElements=null, signature=null, issuerSignatureProtectedHeader=null]", bundle.toString());
		assertThrows(IllegalArgumentException.class, bundle::getSignedData);
	}

	@Test
	public void testToStringWithNullSignedElement() {
		MobileTicketBundle bundle = new MobileTicketBundle(new byte[][] { { (byte) 0xA0 }, null }, new byte[] { 1 }, null);

		assertEquals("MobileTicketBundle [majorVersion=1, signedElements=[A0, null], signature=01, issuerSignatureProtectedHeader=null]", bundle.toString());
		assertThrows(IllegalArgumentException.class, bundle::getSignedData);
	}
}
