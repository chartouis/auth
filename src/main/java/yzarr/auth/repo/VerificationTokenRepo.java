package yzarr.auth.repo;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.LockModeType;
import yzarr.auth.model.User;
import yzarr.auth.model.VerificationToken;
import yzarr.auth.model.enums.TokenType;

public interface VerificationTokenRepo extends JpaRepository<VerificationToken, UUID> {
    @Transactional
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<VerificationToken> findByTokenHash(String hash);

    Optional<VerificationToken> findByMetadata(String metadata);

    Optional<VerificationToken> findTopByUserAndTypeOrderByIssuedAtDesc(User user, TokenType type);

}
