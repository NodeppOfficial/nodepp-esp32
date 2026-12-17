/*
 * Copyright 2023 The Nodepp Project Authors. All Rights Reserved.
 *
 * Licensed under the MIT (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/NodeppOfficial/nodepp/blob/main/LICENSE
 */

/*────────────────────────────────────────────────────────────────────────────*/

#ifndef NODEPP_SSL
#define NODEPP_SSL
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

/*────────────────────────────────────────────────────────────────────────────*/

#include "initializer.h"
#include "socket.h"
#include "crypto.h"

#include "mbedtls/ssl.h"
#include "mbedtls/error.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"

/*────────────────────────────────────────────────────────────────────────────*/

namespace nodepp { class ssl_t {
protected:

    using onSNI = function_t<ssl_t*,string_t>;

    enum STATE : uchar { 
         SSL_STATE_UNKNOWN   = 0b00000000,
         SSL_STATE_USED      = 0b00000010,
         SSL_STATE_CONNECTED = 0b00000001,
         SSL_STATE_SERVER    = 0b10000000
    };

    struct NODE {

        mbedtls_ssl_context      ssl;
        mbedtls_ssl_config       conf;
        mbedtls_x509_crt         cert;
        mbedtls_pk_context       pkey;
        mbedtls_entropy_context  entropy;
        mbedtls_ctr_drbg_context ctr_drbg;
        
        string_t key_path, crt_path, alpn;
        ptr_t<string_t> protocol_list;
        ptr_t<char*>    alpn_list;
        ptr_t<X509_t>   x509;
        ptr_t<onSNI>    sni ;

        uchar state = 0;

        NODE() {
            mbedtls_pk_init        (&pkey);
            mbedtls_ssl_init       (&ssl) ;
            mbedtls_x509_crt_init  (&cert);
            mbedtls_ssl_config_init(&conf);
            mbedtls_entropy_init   (&entropy);
            mbedtls_ctr_drbg_init  (&ctr_drbg);
        }

       ~NODE() {
            mbedtls_pk_free        (&pkey);
            mbedtls_ssl_free       (&ssl) ;
            mbedtls_x509_crt_free  (&cert);
            mbedtls_ssl_config_free(&conf);
            mbedtls_entropy_free   (&entropy);
            mbedtls_ctr_drbg_free  (&ctr_drbg);
        }

    };  ptr_t<NODE> obj;

    /*─······································································─*/
    
    bool is_connected() const noexcept { return obj->state & STATE::SSL_STATE_CONNECTED; }

    bool    is_server() const noexcept { return obj->state & STATE::SSL_STATE_SERVER; }

    bool is_available() const noexcept { return obj->state & STATE::SSL_STATE_USED; }

    /*─······································································─*/

    static int bio_write( void *b, const uchar *buf, size_t len ) { do {

        auto stream = (socket_t*)b; if( b==nullptr ){ break; }
        auto nlen   = min( (ulong)len, stream->get_buffer_size() );

        if( stream->is_closed() ){ break; }
        int c = stream->socket_t::__write( (char*) buf, nlen ); 

        if  ( c<=0 ){
        if  ( stream->socket_t::is_waiting() )
            { return MBEDTLS_ERR_SSL_WANT_WRITE; }
        else{ stream->socket_t::stop(); break  ; }}

    return c; } while(0); return -1; }

    static int bio_read( void *b, uchar *buf, size_t len ) { do {

        auto stream = (socket_t*) b; if( b==nullptr ){ break; }
        auto nlen   = min( (ulong)len, stream->get_buffer_size() );

        if( stream->is_closed() ){ break; }
        int c = stream->socket_t::__read( (char*) buf, nlen );

        if  ( c<=0 ){
        if  ( stream->socket_t::is_waiting() )
            { return MBEDTLS_ERR_SSL_WANT_READ; }
        else{ stream->socket_t::stop(); break ; }}

    return c; } while(0); return -1; }
    
    /*─······································································─*/

    template< class T >
    int is_blocked( T* stream, int c ) const noexcept { 
        return ( c==MBEDTLS_ERR_SSL_WANT_WRITE           ||
                 c==MBEDTLS_ERR_SSL_WANT_READ            ||
                 c==MBEDTLS_ERR_SSL_ASYNC_IN_PROGRESS    ||
                 c==MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS   ||
                 c==MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED 
        );
    }

    /*─······································································─*/

    static int sni_callback( void *arg, mbedtls_ssl_context *ssl, const uchar *name, size_t len ) {
        if( name==nullptr || ssl==nullptr || arg==nullptr || len==0 ){ return 0; }
        
        string_t servername((char*)name,(ulong)len); onSNI* func = (onSNI*) arg; 
        ssl_t* new_ssl_obj = func->emit(servername);
        
        if( new_ssl_obj != nullptr ){ 
            return mbedtls_ssl_set_hs_own_cert(
                   ssl, &new_ssl_obj->obj->cert, 
                   /**/ &new_ssl_obj->obj->pkey
        ); }

    return 0; }

    /*─······································································─*/

    int configure_context() const noexcept { 

        mbedtls_ssl_config_defaults(&obj->conf, is_server()?
                                     MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT
        );

        if( !obj->alpn_list.null() ) 
          { mbedtls_ssl_conf_alpn_protocols(&obj->conf, (const char**)obj->alpn_list.get()); }
        if( obj->sni != nullptr ) 
          { mbedtls_ssl_conf_sni(&obj->conf, sni_callback, obj->sni.get()); }

        if( !obj->crt_path.empty() && !obj->key_path.empty() ) {

            mbedtls_x509_crt_parse_file( &obj->cert, obj->crt_path.get() );
            mbedtls_pk_parse_keyfile   ( &obj->pkey, obj->key_path.get()  , NULL, mbedtls_ctr_drbg_random, &obj->ctr_drbg );
            mbedtls_ssl_conf_own_cert  ( &obj->conf, &obj->cert, &obj->pkey );

        } elif( !obj->x509.null() ) { 

            auto cert = obj->x509->write_certificate_to_memory();
            auto key  = obj->x509->write_private_key_to_memory();

            mbedtls_x509_crt_parse   ( &obj->cert, (const uchar*)cert.get(), cert.size()+1 );
            mbedtls_pk_parse_key     ( &obj->pkey, (const uchar*)key .get(), key .size()+1  , NULL, 0, mbedtls_ctr_drbg_random, &obj->ctr_drbg );
            mbedtls_ssl_conf_own_cert( &obj->conf, &obj->cert, &obj->pkey );

        } else { return -1; }
        
        mbedtls_ssl_conf_rng     (&obj->conf, mbedtls_ctr_drbg_random, &obj->ctr_drbg);
        mbedtls_ssl_conf_authmode(&obj->conf, MBEDTLS_SSL_VERIFY_NONE);

        auto crt = obj->cert.next; while( crt!=nullptr ){
             mbedtls_ssl_conf_ca_chain(&obj->conf, crt, NULL); 
             crt = crt->next;
        }

        mbedtls_ssl_conf_min_version(&obj->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
        mbedtls_ssl_conf_max_version(&obj->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
        
    return 1; }

    /*─······································································─*/

public:

    ssl_t( const string_t& key, const string_t& cert ) : obj( 0UL ) { NODEPP_CRYPTO_INITIALIZATOR();
        mbedtls_ctr_drbg_seed(&obj->ctr_drbg, mbedtls_entropy_func, &obj->entropy, NULL, 0);
        obj->key_path = key; obj->crt_path = cert;
        obj->state = STATE::SSL_STATE_USED;
    }

    ssl_t( ssl_t& xtc, int /*unused*/ ) : obj( 0UL ) { NODEPP_CRYPTO_INITIALIZATOR();
        mbedtls_ctr_drbg_seed(&obj->ctr_drbg, mbedtls_entropy_func, &obj->entropy, NULL, 0);
        mbedtls_ssl_setup(&obj->ssl, &xtc.obj->conf);
        obj->alpn  = xtc.get_alpn_protocol();
        obj->state = STATE::SSL_STATE_USED;
    }

    ssl_t() : obj( 0UL ) { NODEPP_CRYPTO_INITIALIZATOR();
        mbedtls_ctr_drbg_seed(&obj->ctr_drbg, mbedtls_entropy_func, &obj->entropy, NULL, 0);
    thread_local static ptr_t<X509_t> cert; if( cert.null() ) {
        cert= type::bind( X509_t() ); 
        cert->generate( "Node", "Node", "Node" );
    }   obj->state = STATE::SSL_STATE_USED; obj->x509 = cert; }

    /*─······································································─*/

    int create_server() { obj->state|= STATE::SSL_STATE_SERVER; return configure_context(); }

    int create_client() { obj->state&=~STATE::SSL_STATE_SERVER; return configure_context(); }

    /*─······································································─*/

    int set_hostname( const string_t& name ) const noexcept {
        if( !is_available() ){ return -1; }
        return mbedtls_ssl_set_hostname( &obj->ssl, name.data() );
    }

    string_t get_hostname() const noexcept {
        if( !is_available() || obj == nullptr ){ return nullptr; }
        return obj->ssl.hostname;
    }

    /*─······································································─*/

    template<class T> int _connect( T* stream ) const noexcept { do {
    if( is_connected() ){ break; }

        mbedtls_ssl_set_bio( &obj->ssl, (void*)stream, bio_write, bio_read, NULL );
        
        int c = mbedtls_ssl_handshake( &obj->ssl ); if( c==0 ) {
            const char* alpn = mbedtls_ssl_get_alpn_protocol( &obj->ssl );
            obj->state|= STATE::SSL_STATE_CONNECTED;
            obj->alpn  = alpn ? alpn : ""; break;
        } elif( is_blocked( stream, c ) ){ return -2; } 

    return -1; } while(0); return 1; }

    /*─······································································─*/

    template< class T >
    int _read ( T* stream, char* bf, ulong sx ) const noexcept { return __read ( stream, bf, sx ); }
    
    template< class T >
    int _write( T* stream, char* bf, ulong sx ) const noexcept { return __write( stream, bf, sx ); }

    /*─······································································─*/

    template<class T>
    int __read( T* stream, char* bf, ulong sx ) const noexcept {
        if( !is_available()|| stream->is_closed() ){ return -1; }
        int c=0; if( ( c=_connect ( stream ) )<=0 ){ return  c; }

        mbedtls_ssl_set_bio(&obj->ssl, (void *)stream, bio_write, bio_read, NULL);
        c= mbedtls_ssl_read( &obj->ssl,(uchar*)bf, sx ); 
        
    return is_blocked( stream, c ) ? -2 : c; }

    template<class T>
    int __write( T* stream, char* bf, ulong sx ) const noexcept {
        if( !is_available()|| stream->is_closed() ){ return -1; }
        int c=0; if( ( c=_connect ( stream ) )<=0 ){ return  c; }

        mbedtls_ssl_set_bio(&obj->ssl, (void *)stream, bio_write, bio_read, NULL);
        c=mbedtls_ssl_write(&obj->ssl, (const uchar*)bf, sx );
        
    return is_blocked( stream, c ) ? -2 : c; }

    /*─······································································─*/

    template< class T >
    int _write_( T* stream, char* bf, const ulong& sx, ulong* sy ) const noexcept {
    if( sx==0 || stream->is_closed() ){ return -1; } while( *sy<sx ) {
        int c = __write( stream, bf + *sy, sx - *sy );
        if( c==-2 ) /*--*/ { return -2; }
        if( c > 0 ){ *sy+= c; continue; } 
    break; } return *sy; }

    template< class T >
    int _read_( T* stream, char* bf, const ulong& sx, ulong* sy ) const noexcept {
    if( sx==0 || stream->is_closed() ){ return -1; } while( *sy<sx ) {
        int c = __read( stream, bf + *sy, sx - *sy );
        if( c==-2 ) /*--*/ { return -2; }
        if( c > 0 ){ *sy+= c; continue; } 
    break; } return *sy; }

    /*─······································································─*/

    void set_sni_callback ( const onSNI& callback ) const noexcept { 
         obj->sni = type::bind( callback ); 
    }

    string_t get_alpn_protocol() const noexcept { return obj->alpn; }

    /*─······································································─*/

    int set_alpn_protocol_list( const initializer_t<string_t>& protocol_list ) const noexcept { 
    if( protocol_list.empty() ){ return -1; }
        obj->protocol_list = protocol_list;

        obj->alpn_list.resize( protocol_list.size()+1 );
        obj->alpn_list.fill  ( nullptr );

        for( int x=protocol_list.size(); x-->0; ){ 
             obj->alpn_list[x] = protocol_list[x].get(); 
        }

    return  1; }

    /*─······································································─*/

    void free() { if( !is_available() ){ return; }
         mbedtls_ssl_close_notify( &obj->ssl );
         obj->state = STATE::SSL_STATE_UNKNOWN;
    }

}; }

/*────────────────────────────────────────────────────────────────────────────*/

#endif

/*────────────────────────────────────────────────────────────────────────────*/

#ifndef NODEPP_SSCOKET
#define NODEPP_SSCOKET

/*────────────────────────────────────────────────────────────────────────────*/

namespace nodepp { class ssocket_t : public socket_t { public: ptr_t<ssl_t> ssl;
    
    ssocket_t( ssl_t ctx, int df, ulong size=NODEPP_CHUNK_SIZE ) noexcept :
    socket_t ( df, size ), ssl({ ssl_t( ctx, df ) }) {}

    ssocket_t( socket_t cli ) noexcept : socket_t( cli ), ssl( 0UL ){}

    ssocket_t( int AF, int SOCK, int IPPROTO ) noexcept : 
    socket_t ( AF, SOCK, IPPROTO ) , ssl( 0UL ){}

    ssocket_t() noexcept : socket_t(), ssl( 0UL ) {}

    /*─······································································─*/

    virtual int __read( char* bf, const ulong& sx ) const noexcept override {
        if ( process::millis() > get_recv_timeout() || is_closed() )
           { return -1; } if ( sx==0 ) { return  0; }
        if ( ssl.null() ) /*--------*/ { return -1; }
        return ssl[0]._read( this, bf, sx ); 
    }

    virtual int __write( char* bf, const ulong& sx ) const noexcept override {
        if ( process::millis() > get_send_timeout() || is_closed() )
           { return -1; } if ( sx==0 ) { return  0; } 
        if ( ssl.null() ) /*--------*/ { return -1; }
        return ssl[0]._write( this, bf, sx ); 
    }
    
};}

/*────────────────────────────────────────────────────────────────────────────*/

#endif

/*────────────────────────────────────────────────────────────────────────────*/