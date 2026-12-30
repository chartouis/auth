package consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
class Item {
    @Id Long id;
}

interface ItemRepository extends JpaRepository<Item, Long> {}

@SpringBootTest(classes = ConsumerApplicationTest.Application.class, properties = {
        "yzarr.auth.frontend-url=https://app.example",
        "yzarr.auth.jwt-secret=dGVzdHNlY3JldGtleXRlc3RzZWNyZXRrZXl0ZXN0c2Vj",
        "yzarr.auth.oauth=true", "yzarr.auth.requests-per-minute=3",
        "spring.security.oauth2.client.registration.google.client-id=test",
        "spring.security.oauth2.client.registration.google.client-secret=test",
        "spring.security.oauth2.client.registration.google.scope=openid,email,profile"
})
class ConsumerApplicationTest {
    @SpringBootApplication
    static class Application {}

    @Test
    void starterCoexistsWithApplicationJpaAndGoogle(@Autowired WebApplicationContext context,
            @Autowired ItemRepository items) throws Exception {
        var item = new Item();
        item.id = 1L;
        items.save(item);
        assertThat(items.count()).isOne();
        var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
        mvc.perform(get("/oauth2/authorization/google"))
                .andExpect(redirectedUrlPattern("https://accounts.google.com/**"));
        var csrf = mvc.perform(get("/auth/csrf").servletPath("/auth/csrf").header("Origin", "https://app.example"))
                .andExpect(header().string("Access-Control-Allow-Origin", "https://app.example"))
                .andExpect(status().isOk()).andReturn().getResponse();
        mvc.perform(post("/auth/register").servletPath("/auth/register")
                .cookie(csrf.getCookie("XSRF-TOKEN")).header("X-XSRF-TOKEN", csrf.getContentAsString())
                .contentType("application/json").content("{\"email\":\"consumer@example.org\",\"password\":\"Password123!\"}"))
                .andExpect(status().isOk());
        mvc.perform(get("/auth/csrf").servletPath("/auth/csrf"))
                .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"));
    }
}
