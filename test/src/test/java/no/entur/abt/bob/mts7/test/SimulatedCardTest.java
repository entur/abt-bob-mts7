package no.entur.abt.bob.mts7.test;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class SimulatedCardTest {

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] getApplicationRelatedDataResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, getApplicationRelatedDataResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(getApplicationRelatedDataResponse);
	}

	@Test
	public void testGetApplicationRelatedDataOfCardWithoutIt() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"));

		assertThat(response).isEqualTo(new byte[] { 0x6A, (byte) 0x88 });
	}

	@Test
	public void testGetDataOfMobileTicketBundle() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CA7F2100"));

		assertThat(response).isEqualTo(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 });
	}

	@Test
	public void testGetNextDataOfMobileTicketBundle() throws Exception {
		byte[] selectApplicationResponse = { (byte) 0x90, 0x00 };
		byte[] mtb = { 0x01, 0x02, 0x03 };
		byte[] internalAuthenticateResponse = { (byte) 0x90, 0x00 };
		SimulatedCard card = new SimulatedCard(selectApplicationResponse, true, 256, mtb, internalAuthenticateResponse);

		byte[] response = card.transceive(ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100"));

		assertThat(response).isEqualTo(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 });
	}

}
