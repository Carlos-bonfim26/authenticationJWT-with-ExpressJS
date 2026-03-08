// imports
require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
// Models
const User = require("./models/User");

const app = express();
// config JSON
app.use(express.json());
// Open route
app.get("/", (req, res) => {
  res.status(200).json({ msg: "bem vindo a minha API" });
});
// private route
app.get("/user/:id", checkToken, async (req, res) => {
  const id = req.params.id;

  //check if user exists
  const user = await User.findById(id, "-password -_id");

  if (!user) {
    return res.status(404).json({ msg: "Usuário não encontrado" });
  }
  res.status(200).json({ user });
});
function checkToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ msg: "Acesso negado!" });
  }
  try {
    const secret = process.env.SECRET;
    jwt.verify(token, secret);

    next()
  } catch (error) {
    res.status(400).json({ msg: "Token inválido" });
  }
}
// register user
app.post("/auth/register", async (req, res) => {
  const { name, email, password, confirmPassword } = req.body;

  // validations
  if (!name || !email || !password) {
    return res.status(422).json({ msg: "Preencha todos os dados, por favor!" });
  }

  if (password !== confirmPassword) {
    return res.status(422).json({ msg: "As senhas não conferem" });
  }
  // check if user exists
  const userExists = await User.findOne({ email: email });
  if (userExists) {
    return res.status(422).json({ msg: "Esse email já está sendo utilizado" });
  }

  // created password
  const salt = await bcrypt.genSalt(12);
  const passwordHash = await bcrypt.hash(password, salt);

  // create user
  const user = new User({
    name,
    email,
    password: passwordHash,
  });
  try {
    await user.save();
    res.status(201).json({ msg: "Usuário criado com sucesso" });
  } catch (error) {
    res.status(500).json({
      msg: "Não foi possível realizar o cadastro, tente novamente mais tarde",
    });
  }
  return res.status(200).json({ msg: "Usuário criado com sucesso" });
});

// login User
app.post("/auth/user", async (req, res) => {
  const { email, password } = req.body;

  // validations
  if (!email || !password) {
    return res.status(422).json({ msg: "Preencha todos os dados, por favor!" });
  }
  // check if user exists
  const user = await User.findOne({ email: email });
  if (!user) {
    return res.status(404).json({ msg: "Esse usuário não encontrado" });
  }
  // check if password match
  const checkPassword = await bcrypt.compare(password, user.password);

  if (!checkPassword) {
    return res.status(401).json({ msg: "Usuário ou senha inválido" });
  }
  try {
    const secret = process.env.SECRET;
    const token = jwt.sign(
      {
        id: user._id,
      },
      secret,
    );
    res.status(200).json({ msg: "autenticação realizada com sucesso", token });
  } catch {
    console.log(error);
    res
      .status(500)
      .json({ msg: "Erro no servidor, tente novamente mais tarde!" });
  }
});
// credenciais
const dbUser = process.env.DB_USER;
const dbPassword = process.env.DB_PASS;
mongoose
  .connect(
    `mongodb+srv://${dbUser}:${dbPassword}@cluster0.4jx4lho.mongodb.net/?appName=Cluster0`,
  )
  .then(() => {
    app.listen(3000);
    console.log("conectado ao banco");
  })
  .catch((err) => console.log(err));
