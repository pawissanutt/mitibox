# MitiBox

MitiBox is a planned local development service for Linux. Its first test is to run two copies of the same web app on port 3000, edit them in separate terminals and stop one without affecting the other.

This repository contains the project brief. There is no runnable service yet.

## First release

A Rust daemon will manage rootless Podman containers. A CLI and Rust client will use a versioned API over a private Unix socket. Each environment starts from a snapshot and has its own writable files, process tree, network namespace and resource limits. Clients can attach to a terminal or connect to a web service by environment and internal port.

Disconnecting leaves programs running. Stopping an environment ends its programs but keeps its files. Starting it again creates a new run. Deleting a stopped environment removes its private data, not the original project.

## Boundaries

MitiBox targets trusted development workloads. Containers share the host kernel. Missing isolation controls must prevent startup rather than cause commands to run on the host.

MitiBox works independently of Kithyard. Kithyard can add project and Build snapshots, device pairing, remote access and its own user interface through a client adapter. MitiBox does not manage agents, tasks, trading accounts or remote device credentials.
