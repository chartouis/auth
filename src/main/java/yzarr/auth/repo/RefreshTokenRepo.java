package yzarr.auth.repo;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.LockModeType;
import yzarr.auth.model.RefreshToken;
import yzarr.auth.model.User;
import yzarr.auth.model.enums.RefreshTokenStatus;

@Repository
public interface RefreshTokenRepo extends JpaRepository<RefreshToken, UUID> {
    @Transactional
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<RefreshToken> findByTokenHash(String hash);

    List<RefreshToken> findByUserAndStatus(User user, RefreshTokenStatus status);
}
