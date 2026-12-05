package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.Mts1Algorithms;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;

/**
 * The order of the checks of a card, which decides who is to blame for a card with more than one thing wrong with it, or which was not completely read. The
 * same for the card factories and the processors, and for those which verify the trust chain and those which verify the key pair only, apart from the
 * issuer of the certificate, which only the former look up.
 */

public class VerificationOrderTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;
	private static ExecutorService executor;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(EmulatedMts7CardIssuer.toParticipantMetadata(issuer))
				.build();
		executor = Executors.newCachedThreadPool();
	}

	@AfterAll
	public static void shutdown() {
		executor.shutdownNow();
	}

	// the certificate is checked before the signature of the card, and whether the card is revoked before what the certificate says of itself

	@Test
	public void testRevokedCardWithACertificateWhichIsNotValidFromATimestampOnTheBackendVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(thumbprint -> true)
				.build();

		assertThrows(RevokedCardInvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testRevokedCardWithACertificateWhichIsNotValidFromATimestampWithAProcessorVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.withRevokedCards(thumbprint -> true)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(RevokedCardInvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testRevokedCardWithACertificateWhichIsNotValidFromATimestampOnTheBackendVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(null, thumbprint -> true);

		assertThrows(RevokedCardInvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testRevokedCardWithACertificateWhichIsNotValidFromATimestampWithAProcessorVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(null, executor, thumbprint -> true).create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(RevokedCardInvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testClonedCardWithACertificateWhichIsNotValidFromATimestampOnTheBackendVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.build();

		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testClonedCardWithACertificateWhichIsNotValidFromATimestampWithAProcessorVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(InvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testClonedCardWithACertificateWhichIsNotValidFromATimestampOnTheBackendVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testClonedCardWithACertificateWhichIsNotValidFromATimestampWithAProcessorVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("garbage")
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(null, executor).create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(InvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	// the signature of the card is checked before its application-related data

	@Test
	public void testClonedCardOfAnotherParticipantThanItsIssuerOnTheBackendVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(12)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.build();

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testClonedCardOfAnotherParticipantThanItsIssuerWithAProcessorVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(12)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testClonedCardOfAnotherParticipantThanItsIssuerOnTheBackendVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(12)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testClonedCardOfAnotherParticipantThanItsIssuerWithAProcessorVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(12)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(null, executor).create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	// an issuer which is not a number: looked up before the signature of the card when the trust chain is verified, and otherwise only compared with the
	// participant identifier, last

	@Test
	public void testIssuerWhichIsNotANumberWithoutTheSignatureOnTheBackendVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(read.getSelectApplicationOutput());
		payloads.setGetDataOutput(read.getGetDataOutput());
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.build();

		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(payloads));
	}

	@Test
	public void testIssuerWhichIsNotANumberWithoutTheSignatureWithAProcessorVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();
		processor.onSelectApplication(read.getSelectApplicationOutput());
		processor.onGetData(read.getGetDataOutput());
		processor.close();

		processor.run();

		assertThrows(InvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testIssuerWhichIsNotANumberOnTheBackendVerifyingTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.build();

		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	@Test
	public void testIssuerWhichIsNotANumberWithoutTheSignatureOnTheBackendVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(read.getSelectApplicationOutput());
		payloads.setGetDataOutput(read.getGetDataOutput());
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		assertThrows(MissingCardCommandsException.class, () -> factory.create(payloads));
	}

	@Test
	public void testIssuerWhichIsNotANumberWithoutTheSignatureWithAProcessorVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(null, executor).create();
		processor.onSelectApplication(read.getSelectApplicationOutput());
		processor.onGetData(read.getGetDataOutput());
		processor.close();

		processor.run();

		assertThrows(MissingCardCommandsException.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testIssuerWhichIsNotANumberOnTheBackendVerifyingTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(card.read()));
	}

	// the algorithm of the card is known to the reader from its certificate, before the certificate is verified

	@Test
	public void testAlgorithmOfACardWhichIsNotSignedByItsIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertEquals(Mts1Algorithms.ES256, processor.waitForAlgorithm(1));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testAlgorithmOfACardWhoseIssuerIsNotANumber() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("abc")
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertEquals(Mts1Algorithms.ES256, processor.waitForAlgorithm(1));
		assertThrows(InvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

	@Test
	public void testNoAlgorithmOfACardWithoutTheAlgorithmOfItsIssuerSignature() throws Exception {
		// rejected before the algorithm of the card is looked at
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withoutAlgorithm()
				.build();
		Mts7Processor processor = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(executor)
				.build()
				.create();

		EmulatedMts7CardVerifiers.process(processor, card);

		assertEquals(null, processor.waitForAlgorithm(1));
		assertThrows(InvalidCardMts7Exception.class, () -> processor.waitForVerify(0));
	}

}
