Vagrant.configure("2") do |config|
  config.vm.box = "ubuntu/jammy64"
  config.vm.hostname = "qsoc-server"

  config.vm.provider "virtualbox" do |vb|
    vb.name = "qsoc-server"
    vb.memory = 4096
    vb.cpus = 2
  end

  config.vm.network "private_network", type: "dhcp"

  config.vm.provision "shell", path: "testbed/provision.sh"
end