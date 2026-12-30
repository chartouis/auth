package yzarr.auth.service;

import java.util.Optional;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import yzarr.auth.AuthProperties;
import yzarr.auth.model.AuthException;
import yzarr.auth.model.User;
import yzarr.auth.model.enums.AuthProvider;
import yzarr.auth.model.enums.ErrorCode;
import yzarr.auth.repo.UserRepo;

@Service
public class UserService {

    private final UserRepo userRepo;
    private final BCryptPasswordEncoder encoder;
    private final AuthProperties props;

    public UserService(UserRepo userRepo, BCryptPasswordEncoder encoder, AuthProperties props) {
        this.userRepo = userRepo;
        this.encoder = encoder;
        this.props = props;
    }

    public User findUser(String email) {
        Optional<User> ouser = userRepo.findByEmail(email);
        if (ouser.isEmpty()) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
        return ouser.get();
    }

    public boolean exists(String email) {
        return userRepo.existsByEmail(email);
    }

    public void existsAndThrow(String email) {
        if (exists(email)) {
            throw new AuthException(ErrorCode.EMAIL_ALREADY_EXISTS);
        }
    }

    public User createUser(String email, String password) {
        if (!props.isLocalAuth()) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
        existsAndThrow(email);
        String passwordHash = encoder.encode(password);
        User user = new User(email, passwordHash);
        user.setProvider(AuthProvider.LOCAL);
        user.setEmailVerified(!props.isEmailVerification());
        try {
            return userRepo.save(user);
        } catch (DataIntegrityViolationException ex) {
            if (exists(email)) {
                throw new AuthException(ErrorCode.EMAIL_ALREADY_EXISTS);
            }
            throw ex;
        }
    }

    @Transactional
    public User resolveGoogleUser(String subject, String email, String name) {
        User user = userRepo.findByProviderAndProviderSubject(AuthProvider.GOOGLE, subject).orElse(null);
        if (user != null && !user.isActive()) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
        if (user != null && email.equals(user.getEmail())) {
            return user;
        }
        // An email match alone never authorizes linking two identities.
        existsAndThrow(email);
        if (user == null) {
            user = new User(email, null);
            if (name != null && !name.isBlank()) {
                user.setUsername(name);
            }
            user.setProvider(AuthProvider.GOOGLE);
            user.setProviderSubject(subject);
        } else {
            user.setEmail(email);
        }
        user.setEmailVerified(true);
        return userRepo.saveAndFlush(user);
    }

    public User findLocalUser(String email) {
        User user = findUser(email);
        requireLocal(user);
        return user;
    }

    private void requireLocal(User user) {
        if (!props.isLocalAuth() || user.getProvider() != AuthProvider.LOCAL || !user.isActive()) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
    }

    public boolean matches(String raw, String hash) {
        return encoder.matches(raw, hash);
    }

    public void matches(String raw, User user) {
        requireLocal(user);
        if (!matches(raw, user.getPasswordHash())) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
    }

    public User changePassword(User user, String newPassword) {
        requireLocal(user);
        user.setPasswordHash(encoder.encode(newPassword));
        return userRepo.save(user);
    }

}
