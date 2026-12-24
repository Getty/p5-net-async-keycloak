requires 'perl', '5.020';
requires 'Crypt::JWT', '0.030';   # string verify_iss/verify_aud (0.029), PS* with a JWKS key
requires 'Future';
requires 'Future::AsyncAwait';
requires 'IO::Async';
requires 'IO::Async::SSL';
requires 'JSON::MaybeXS', '1.004000';
requires 'Moo';
requires 'Net::Async::HTTP';
requires 'Type::Tiny';
requires 'URI';
requires 'WWW::Keycloak', '0.002';
requires 'namespace::autoclean', '0.16';

on test => sub {
    requires 'CryptX';
    requires 'HTTP::Message';
    requires 'Test::More', '0.96';
};
