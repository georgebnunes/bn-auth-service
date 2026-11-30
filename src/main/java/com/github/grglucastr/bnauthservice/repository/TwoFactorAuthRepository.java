package com.github.grglucastr.bnauthservice.repository;

import com.github.grglucastr.bnauthservice.entity.TwoFactorAuth;
import com.github.grglucastr.bnauthservice.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface TwoFactorAuthRepository extends JpaRepository<TwoFactorAuth, Long> {

    Optional<TwoFactorAuth> findByUser(User user);

    /** Locks the row until the transaction ends. Use it before changing a record, so attempts are never lost. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<TwoFactorAuth> findWithLockByUser(User user);

    boolean existsByUser(User user);

}
