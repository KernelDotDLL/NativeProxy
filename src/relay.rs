use std::net::{Shutdown, TcpStream};
use std::{io, thread};

pub fn run(client: TcpStream, outbound: TcpStream) {
    let (Ok(mut client_read), Ok(mut outbound_write)) = (client.try_clone(), outbound.try_clone())
    else {
        eprintln!("relay: cannot clone sockets");
        return;
    };
    let mut client_write = client;
    let mut outbound_read = outbound;

    let upstream = thread::spawn(move || {
        if let Err(e) = io::copy(&mut client_read, &mut outbound_write) {
            eprintln!("relay client->target: {e}");
        }
        let _ = outbound_write.shutdown(Shutdown::Write);
    });

    let downstream = thread::spawn(move || {
        if let Err(e) = io::copy(&mut outbound_read, &mut client_write) {
            eprintln!("relay target->client: {e}");
        }
        let _ = client_write.shutdown(Shutdown::Write);
    });

    let _ = upstream.join();
    let _ = downstream.join();
}
