package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import no.entur.abt.bob.mts7.api.Mts7Card;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

public class LenientMts7CardFactoryTest {

	@Test
	public void testGenuineCard() throws Exception {

		byte[] challenge = ByteArrayHexStringConverter.hexStringToByteArray("0000000000000000000000000000000000000000000000000000000000000000");
		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
		byte[] signatureResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

		LenientMts7CardFactory factory = new LenientMts7CardFactory();

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));
		binaryCard.setGetDataOutput(fromResponseApdu(getNextDataResponse));
		binaryCard.setInternalAuthenticateInput(challenge);
		binaryCard.setInternalAuthenticateOutput(fromResponseApdu(signatureResponse));

		Mts7Card card = factory.create(binaryCard);

		assertThat(card).hasVerifiedKeyPair();

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testEmulatedCard() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();

		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details).isVerifiedWithoutTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
	}

	@Test
	public void testCertificateWhichIsValidFromSomethingWhichIsNotATimestamp() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("tomorrow")
				.withExpires("20301231T235959Z")
				.build();

		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		// the card is read as far as it goes: the validity period is left out, also the part of it which is a timestamp
		assertThat(details).isVerifiedWithoutTrustChain()
				.hasIssuerIdentifier("10")
				.hasIssuerKeyIdentifier("10:1")
				.hasNotBefore(null)
				.hasExpires(null);
	}

	@Test
	public void testCertificateWhichExpiresAtSomethingWhichIsNotATimestamp() throws Exception {
		// the other way around: from when the certificate is valid is a timestamp, and is read first
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("20200101T000000Z")
				.withExpires("2030-12-31")
				.build();

		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		// not half of a validity period
		assertThat(details).isVerifiedWithoutTrustChain()
				.hasIssuerIdentifier("10")
				.hasIssuerKeyIdentifier("10:1")
				.hasNotBefore(null)
				.hasExpires(null);
	}

	@Test
	public void testEmulatedCardWhoseSelectApplicationResponseIsEmpty() throws Exception {
		// the reader asks for the application-related data, which has the participant identifier and the serial
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.withSelectApplication(select -> select.empty())
				.build();

		Mts7ApduPayloads payloads = new LenientMts7ApduPayloadsFactory().createCard(card.read());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details).isVerifiedWithoutTrustChain()
				.hasParticipantIdentifier(10);
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
	}

	@Test
	public void testNoInteralAuthenticate() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());

		// the card was read up to its signature: the select application response and the MTB
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(read.getSelectApplicationOutput());
		payloads.setGetDataOutput(read.getGetDataOutput());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
	}

	@Test
	public void testNoGetNextData() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());

		// the card was read up to its MTB: the select application response only
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(read.getSelectApplicationOutput());

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
	}

	public byte[] fromResponseApdu(byte[] response) {
		byte[] payload = new byte[response.length - 2];
		System.arraycopy(response, 0, payload, 0, payload.length);
		return payload;
	}

	// from the exchanges with the card, as far as they go, which LenientMts7ApduPayloadsFactory of these tests sorts out

	@Test
	public void testExchanges() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		Mts7ApduExchanges exchanges = card.read();

		Mts7ApduPayloads payloads = new LenientMts7ApduPayloadsFactory().createCard(exchanges);

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details)
				.hasVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
	}

	@Test
	public void testExchangesWithoutInternalAuthenticate() throws Exception {
		// the card was read up to its signature, which the other factories reject as missing commands
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		List<Mts7ApduExchange> read = card.read().getExchanges();
		// select application and the MTB, in one response each
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(read.get(0).getCommand(), read.get(0).getResponse())
				.withExchange(read.get(1).getCommand(), read.get(1).getResponse())
				.build();

		Mts7ApduPayloads payloads = new LenientMts7ApduPayloadsFactory().createCard(exchanges);

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertEquals(3, read.size());
		assertThrows(ReaderMts7Exception.class, () -> new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges));
		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
		assertArrayEquals(card.getResources().getThumbprint(), details.getThumbprint());
	}

	@Test
	public void testExchangesOfSelectApplicationOnly() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		List<Mts7ApduExchange> read = card.read().getExchanges();
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(read.get(0).getCommand(), read.get(0).getResponse())
				.build();

		Mts7ApduPayloads payloads = new LenientMts7ApduPayloadsFactory().createCard(exchanges);

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(details.getSerial()));
		assertNull(details.getThumbprint());
	}

	@Test
	public void testNoExchanges() throws Exception {
		Mts7ApduPayloads payloads = new LenientMts7ApduPayloadsFactory().createCard(null);

		Mts7Card details = new LenientMts7CardFactory().create(payloads);

		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertNull(details.getSerial());
	}

	@Test
	public void testNullPayloads() throws Exception {
		Mts7Card details = new LenientMts7CardFactory().create(null);

		assertThat(details)
				.hasNotVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
		assertNull(details.getSerial());
	}

}
