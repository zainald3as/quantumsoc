Vagrant.configure("2") do |config|
  config.vm.box = "ubuntu/jammy64"
  config.vm.hostname = "qsoc-server"

  config.vm.provider "virtualbox" do |vb|
    vb.name = "qsoc-server"
    vb.memory = 8192
    vb.cpus = 4
  end

  config.vm.network "private_network", ip: "192.168.56.10"

  config.vm.provision "shell", path: "testbed/provision.sh"
end