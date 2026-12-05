package no.entur.abt.bob.mts7.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;

import org.junit.jupiter.api.Test;

public class Mts7CardTest {

	@Test
	public void testCopyHasTheCertificateOfTheCard() {
		Mts7Card card = new Mts7Card();
		card.setIssuerIdentifier("10");
		card.setIssuerKeyIdentifier("10:1");
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		Mts7Card copy = new Mts7Card(card);

		assertThat(copy.getIssuerIdentifier()).isEqualTo("10");
		assertThat(copy.getIssuerKeyIdentifier()).isEqualTo("10:1");
		assertThat(copy.getNotBefore()).isEqualTo(Instant.parse("2020-01-01T00:00:00Z"));
		assertThat(copy.getExpires()).isEqualTo(Instant.parse("2030-12-31T23:59:59Z"));
		assertThat(copy).isEqualTo(card);
		assertThat(copy.hashCode()).isEqualTo(card.hashCode());
	}

	@Test
	public void testCardsWithCertificatesWhichExpireAtDifferentTimesAreNotEqual() {
		Mts7Card card = new Mts7Card();
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		Mts7Card other = new Mts7Card();
		other.setExpires(Instant.parse("2031-12-31T23:59:59Z"));

		assertThat(card).isNotEqualTo(other);
	}

	@Test
	public void testCardsFromDifferentIssuerKeysAreNotEqual() {
		Mts7Card card = new Mts7Card();
		card.setIssuerIdentifier("10");
		card.setIssuerKeyIdentifier("10:1");

		Mts7Card other = new Mts7Card();
		other.setIssuerIdentifier("10");
		other.setIssuerKeyIdentifier("10:2");

		assertThat(card).isNotEqualTo(other);
	}

	// the validity period of the certificate

	@Test
	public void testCertificateIsValidWithinItsValidityPeriod() {
		Mts7Card card = new Mts7Card();
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2026-12-04T12:00:00Z"))).isTrue();
	}

	@Test
	public void testCertificateIsNotValidBeforeItsValidityPeriod() {
		Mts7Card card = new Mts7Card();
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2019-12-31T23:59:59Z"))).isFalse();
	}

	@Test
	public void testCertificateIsNotValidAfterItHasExpired() {
		Mts7Card card = new Mts7Card();
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2031-01-01T00:00:00Z"))).isFalse();
	}

	@Test
	public void testCertificateIsValidAtTheTimeFromWhichItIsValid() {
		// rejected if the time is before nbf (MTS1 section 2.4), which this is not
		Mts7Card card = new Mts7Card();
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2020-01-01T00:00:00Z"))).isTrue();
	}

	@Test
	public void testCertificateIsValidAtTheTimeAtWhichItExpires() {
		// rejected after exp (MTS1 section 2.4), which this is not
		Mts7Card card = new Mts7Card();
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2030-12-31T23:59:59Z"))).isTrue();
	}

	@Test
	public void testCertificateIsNotValidTheMomentAfterItExpires() {
		Mts7Card card = new Mts7Card();
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2030-12-31T23:59:59.000000001Z"))).isFalse();
	}

	@Test
	public void testCertificateWhichDoesNotSayFromWhenItIsValid() {
		// valid from when it was issued
		Mts7Card card = new Mts7Card();
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("1999-01-01T00:00:00Z"))).isTrue();
	}

	@Test
	public void testCertificateWhichDoesNotSayWhenItExpires() {
		Mts7Card card = new Mts7Card();
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));

		assertThat(card.isCertificateValidAt(Instant.parse("2999-01-01T00:00:00Z"))).isTrue();
	}

	@Test
	public void testCertificateWithoutValidityPeriod() {
		Mts7Card card = new Mts7Card();

		assertThat(card.isCertificateValidAt(Instant.parse("2026-12-04T12:00:00Z"))).isTrue();
	}

	@Test
	public void testCertificateValidAtRejectsNullTime() {
		Mts7Card card = new Mts7Card();

		assertThatThrownBy(() -> card.isCertificateValidAt(null)).isInstanceOf(NullPointerException.class);
	}

	@Test
	public void testHasMaximumResponseApduLength() {
		Mts7Card card = new Mts7Card();

		assertThat(card.hasMaximumResponseApduLength()).isFalse();
		card.setMaximumResponseApduLength(256);
		assertThat(card.hasMaximumResponseApduLength()).isTrue();
	}

}
